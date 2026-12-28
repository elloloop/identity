package account

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// profileWaiting is an account that is to be deleted at a moment.
func profileWaiting(dueAtMs int64) identity.User {
	return identity.User{Name: "Alice", Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: dueAtMs}
}

// gone says whether an account was deleted.
func (w *profileWorld) gone(ctx context.Context, t *testing.T, userID string) bool {
	t.Helper()
	u, err := w.s.d.Users.Get(ctx, userID)
	require.NoError(t, err)
	return u == nil
}

func TestAskDeletion(t *testing.T) {
	t.Parallel()

	t.Run("the account waits and every session is over", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		atAcme := w.gives(ctx, t, alice, profileEmail("alice@acme.example"))
		w.place(ctx, t, acme, alice, atAcme, "member")
		reports := w.person(ctx, t, identity.User{Name: "Reports", Kind: identity.UserKindNonHuman, OwnerUserID: alice})
		w.as(ctx, alice)
		w.as(ctx, reports)

		due, err := w.s.AskDeletion(w.as(ctx, alice), "I have another account")
		require.NoError(t, err)
		assert.Equal(t, profileStart+30*profileDay, due)

		kept := w.account(ctx, t, alice)
		assert.Equal(t, identity.StatusPendingDeletion, kept.Status)
		assert.Equal(t, due, kept.DeletionScheduledAtMs)
		assert.Zero(t, w.sessions.count(alice))
		assert.Equal(t, []identity.End{{Why: "account_closed", By: alice}}, w.sessions.endsOf(alice))

		assert.Len(t, w.names(ctx, t, alice), 2, "the names stay until the time is over")
		places := profileRead[int](ctx, t, w.db, `SELECT count(*) FROM tenant_memberships WHERE project_id = $1 AND user_id = $2`,
			identity.ProjectOf(ctx).ID, alice)
		assert.Equal(t, 1, places)
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, reports).Status)
		assert.Equal(t, 1, w.sessions.count(reports), "what somebody owns runs on without them")
		assert.Empty(t, w.events.of(alice), "nothing is deleted yet")
		told := w.teller.of(tellClosing, alice)
		require.Len(t, told, 1, "she learns of it while she can still keep the account")
		assert.Equal(t, map[string]string{"until": strconv.FormatInt(due, 10)}, told[0].Fields)
		assert.Empty(t, w.teller.of(tellClosed, alice))

		lines := w.lines(ctx, t, auditDeletionAsked)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Actor)
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, fmt.Sprintf(`{"reason": "I have another account", "deletion_scheduled_at_ms": %d}`, due),
			string(lines[0].Details))
		for _, entry := range w.logs.All() {
			assert.NotContains(t, fmt.Sprint(entry.Message, entry.ContextMap()), "another account", "a log has no words of theirs")
		}
	})

	t.Run("asking again gives the same moment and writes nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		first, err := w.s.AskDeletion(w.as(ctx, alice), "")
		require.NoError(t, err)
		w.passes(profileDay)
		again, err := w.s.AskDeletion(w.as(ctx, alice), "because")
		require.NoError(t, err)
		assert.Equal(t, first, again)
		assert.Len(t, w.lines(ctx, t, auditDeletionAsked), 1)
		assert.Len(t, w.sessions.endsOf(alice), 1)
		assert.Len(t, w.teller.of(tellClosing, alice), 1)
	})

	t.Run("a product that lets nobody wait", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		w.policy.DeletionWaitMs = 0
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		due, err := w.s.AskDeletion(w.as(ctx, alice), "")
		require.NoError(t, err)
		assert.Equal(t, profileStart, due)
		assert.Empty(t, w.teller.of(tellClosing, alice), "there is nothing left to keep")
	})

	t.Run("five times at once is once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		call := w.as(ctx, alice)
		dues := make([]int64, 5)
		for _, err := range profileAtOnce(len(dues), func(n int) (err error) {
			dues[n], err = w.s.AskDeletion(call, "")
			return err
		}) {
			require.NoError(t, err)
		}
		for _, due := range dues {
			assert.Equal(t, profileStart+30*profileDay, due)
		}
		assert.Len(t, w.lines(ctx, t, auditDeletionAsked), 1)
	})

	t.Run("a reason of the most characters there may be", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		_, err := w.s.AskDeletion(w.as(ctx, alice), strings.Repeat("é", identity.MostReason))
		require.NoError(t, err)
	})

	for name, reason := range map[string]string{
		"a reason that is too long":    strings.Repeat("a", identity.MostReason+1),
		"a reason on two lines":        "because\nof this",
		"a reason with a control code": "because\x00",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, identity.User{Name: "Alice"})
			_, err := w.s.AskDeletion(w.as(ctx, alice), reason)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountFieldInvalid)
			assert.Equal(t, identity.StatusActive, w.account(ctx, t, alice).Status)
		})
	}

	for _, tc := range []struct {
		name   string
		who    identity.User
		code   connect.Code
		reason refusal.Reason
	}{
		{
			"an account a company made",
			identity.User{ManagedByTenantID: "a company", SetUpAtMs: profileStart - profileDay},
			connect.CodePermissionDenied, refusal.AccountOfCompany,
		},
		{
			"a non-human identity",
			identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: "its owner"},
			connect.CodePermissionDenied, refusal.AccountNotHuman,
		},
		{
			"an account out of use",
			identity.User{Status: identity.StatusDeactivated},
			connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
		{
			"an account that waits for a parent",
			identity.User{Status: identity.StatusPendingParentalConsent},
			connect.CodeFailedPrecondition, refusal.AccountStateUnsuited,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			if tc.who.ManagedByTenantID != "" {
				tc.who.ManagedByTenantID = w.company(ctx, t, "Acme", "acme.example")
			}
			tc.who.Name = "Alice"
			who := w.person(ctx, t, tc.who)
			_, err := w.s.AskDeletion(w.as(ctx, who), "")
			requireProfileRefusal(t, err, tc.code, tc.reason)
			assert.Zero(t, w.account(ctx, t, who).DeletionScheduledAtMs)
			assert.Equal(t, 1, w.sessions.count(who))
			assert.Empty(t, w.lines(ctx, t, auditDeletionAsked))
		})
	}

	t.Run("the only owner of a company, until somebody else owns it too", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		w.place(ctx, t, acme, alice, w.gives(ctx, t, alice, profileEmail("alice@acme.example")), "owner")
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		_, err := w.s.AskDeletion(w.as(ctx, alice), "")
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.MemberLastOwner)
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, alice).Status)

		w.place(ctx, t, acme, bob, w.gives(ctx, t, bob, profileEmail("bob@acme.example")), "owner")
		_, err = w.s.AskDeletion(w.as(ctx, alice), "")
		require.NoError(t, err)
	})

	t.Run("an account that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.s.AskDeletion(w.as(ctx, "nobody"), "")
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestCallOffDeletion(t *testing.T) {
	t.Parallel()

	t.Run("of an account that waits, and twice writes one line", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, profileWaiting(profileStart+profileDay))
		for range 2 {
			status, err := w.s.CallOffDeletion(w.as(ctx, alice))
			require.NoError(t, err)
			assert.Equal(t, identity.StatusActive, status)
		}
		kept := w.account(ctx, t, alice)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.Zero(t, kept.DeletionScheduledAtMs)
		lines := w.lines(ctx, t, auditDeletionCalledOff)
		require.Len(t, lines, 1)
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, `{"trigger": "explicit"}`, string(lines[0].Details))
	})

	for _, status := range []string{
		identity.StatusActive, identity.StatusDeactivated, identity.StatusPendingParentalConsent,
	} {
		t.Run("of one that is "+status+" says so and changes nothing", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, identity.User{Name: "Alice", Status: status})
			got, err := w.s.CallOffDeletion(w.as(ctx, alice))
			require.NoError(t, err)
			assert.Equal(t, status, got)
			assert.Equal(t, status, w.account(ctx, t, alice).Status)
			assert.Empty(t, w.lines(ctx, t, auditDeletionCalledOff))
		})
	}

	t.Run("of one that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.s.CallOffDeletion(w.as(ctx, "nobody"))
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestCallOff(t *testing.T) {
	t.Parallel()
	for _, trigger := range []string{backBySignIn, backByCall} {
		t.Run(trigger, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, profileWaiting(profileStart+profileDay))
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.callOff(ctx, alice, trigger) }))
			assert.Equal(t, identity.StatusActive, w.account(ctx, t, alice).Status)
			lines := w.lines(ctx, t, auditDeletionCalledOff)
			require.Len(t, lines, 1)
			assert.JSONEq(t, `{"trigger": "`+trigger+`"}`, string(lines[0].Details))
		})
	}

	t.Run("an account that waits for nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob"})
		off := w.person(ctx, t, identity.User{Name: "Eve", Status: identity.StatusDeactivated})
		for _, who := range []string{bob, off} {
			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.callOff(ctx, who, backBySignIn) }))
		}
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, bob).Status)
		assert.Equal(t, identity.StatusDeactivated, w.account(ctx, t, off).Status, "a sign-in switches nobody on")
		assert.Empty(t, w.lines(ctx, t, auditDeletionCalledOff))
	})

	t.Run("the sweep was first and the account is gone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, profileWaiting(profileStart-1))
		_, err := w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		require.True(t, w.gone(ctx, t, alice))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.callOff(ctx, alice, backBySignIn) }))
		assert.True(t, w.gone(ctx, t, alice))
		assert.Empty(t, w.lines(ctx, t, auditDeletionCalledOff))
	})
}

// profileFailing cannot forget the language of one account until it is mended.
type profileFailing struct {
	Languages
	userID string
	mended bool
}

func (f *profileFailing) Forget(ctx context.Context, userID string) error {
	if userID == f.userID && !f.mended {
		return assert.AnError
	}
	return f.Languages.Forget(ctx, userID)
}

func TestSweepDeletions(t *testing.T) {
	t.Parallel()

	t.Run("one that is due goes, and one that is not due or came back stays", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, profileWaiting(profileStart), profileEmail("alice@example.com"))
		bob := w.person(ctx, t, profileWaiting(profileStart+1))
		carol := w.person(ctx, t, profileWaiting(profileStart-profileDay))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Stay(ctx, carol) }))

		deleted, err := w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, deleted)
		assert.True(t, w.gone(ctx, t, alice))
		assert.False(t, w.gone(ctx, t, bob))
		assert.Equal(t, identity.StatusActive, w.account(ctx, t, carol).Status)

		assert.Equal(t, []string{eventDeactivated, eventDeleted}, w.events.of(alice))
		assert.Equal(t, []identity.End{{Why: "account_closed", By: sweeper}}, w.sessions.endsOf(alice))
		lines := w.lines(ctx, t, auditDeleted)
		require.Len(t, lines, 1)
		assert.Equal(t, "system:account-deletion-sweeper", lines[0].Actor)
		assert.Equal(t, alice, lines[0].Target)

		deleted, err = w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Zero(t, deleted)
	})

	t.Run("one that fails is logged and tried again, and the others go", func(t *testing.T) {
		t.Parallel()
		stuck := identity.NewID()
		failing := &profileFailing{userID: stuck}
		w, ctx := newProfileWorld(t, func(d *Deps) { failing.Languages, d.Languages = d.Languages, failing })
		waits := profileWaiting(profileStart - 2)
		waits.ID = stuck
		w.person(ctx, t, waits)
		next := w.person(ctx, t, profileWaiting(profileStart-1))

		deleted, err := w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, deleted)
		assert.True(t, w.gone(ctx, t, next))
		assert.Equal(t, identity.StatusPendingDeletion, w.account(ctx, t, stuck).Status, "nothing of it is half done")
		assert.Empty(t, w.events.of(stuck))
		failed := w.logs.FilterMessage("account_deletion_purge_failed").All()
		require.Len(t, failed, 1, "once a run")
		assert.Equal(t, stuck, failed[0].ContextMap()["user_id"])

		failing.mended = true
		deleted, err = w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, deleted)
		assert.True(t, w.gone(ctx, t, stuck))
	})

	t.Run("more than a page, with one at its head that fails", func(t *testing.T) {
		t.Parallel()
		stuck := identity.NewID()
		w, ctx := newProfileWorld(t, func(d *Deps) { d.Languages = &profileFailing{Languages: d.Languages, userID: stuck} })
		first := profileWaiting(profileStart - profileDay)
		first.ID = stuck
		w.person(ctx, t, first)
		for range sweepPage + 5 {
			w.person(ctx, t, profileWaiting(profileStart-1))
		}
		deleted, err := w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Equal(t, sweepPage+5, deleted)
		assert.Equal(t, 1, w.logs.FilterMessage("account_deletion_purge_failed").Len())
		left := profileRead[int](ctx, t, w.db, `SELECT count(*) FROM users WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
		assert.Equal(t, 1, left)
	})

	t.Run("two replicas at once delete each once", func(t *testing.T) {
		t.Parallel()
		db, bare := storetest.New(t)
		ctx := identity.WithProject(bare, profileProject(bare))
		replicas := []*profileWorld{profileWorldOn(db), profileWorldOn(db)}
		people := make([]string, 30)
		for n := range people {
			people[n] = replicas[0].person(ctx, t, profileWaiting(profileStart-1))
		}
		deleted := make([]int, len(replicas))
		for _, err := range profileAtOnce(len(replicas), func(n int) (err error) {
			deleted[n], err = replicas[n].s.SweepDeletions(ctx)
			return err
		}) {
			require.NoError(t, err)
		}
		assert.Equal(t, len(people), deleted[0]+deleted[1])
		assert.Len(t, replicas[0].lines(ctx, t, auditDeleted), len(people))
		for _, who := range people {
			told := slices.Concat(replicas[0].events.of(who), replicas[1].events.of(who))
			assert.Equal(t, []string{eventDeactivated, eventDeleted}, told)
		}
	})

	t.Run("somebody who became the only owner while they waited goes, and staff hear of it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, profileWaiting(profileStart-1))
		w.place(ctx, t, acme, alice, w.gives(ctx, t, alice, profileEmail("alice@acme.example")), "owner")
		deleted, err := w.s.SweepDeletions(ctx)
		require.NoError(t, err)
		assert.Equal(t, 1, deleted)
		assert.True(t, w.gone(ctx, t, alice))
		told := w.logs.FilterMessage("account_closed_last_owner").All()
		require.Len(t, told, 1)
		assert.Equal(t, map[string]any{"user_id": alice, "tenant_ids": []any{acme}}, told[0].ContextMap())
	})

	t.Run("a server that stops leaves the rest for later", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, profileWaiting(profileStart-1))
		stopped, stop := context.WithCancel(ctx)
		stop()
		deleted, err := w.s.SweepDeletions(stopped)
		require.Error(t, err)
		assert.Zero(t, deleted)
		assert.False(t, w.gone(ctx, t, alice))
	})
}

func TestSweepOne(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	for _, tc := range []struct {
		name string
		who  identity.User
	}{
		{"one that came back after the list was read", identity.User{Name: "Alice"}},
		{"one that came back and asked anew", profileWaiting(profileStart + profileDay)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			who := w.person(ctx, t, tc.who)
			gone, err := w.s.sweepOne(ctx, who)
			require.NoError(t, err)
			assert.False(t, gone)
			assert.False(t, w.gone(ctx, t, who))
		})
	}
	t.Run("one another replica deleted first", func(t *testing.T) {
		t.Parallel()
		gone, err := w.s.sweepOne(ctx, "nobody")
		require.NoError(t, err)
		assert.False(t, gone)
	})
}
