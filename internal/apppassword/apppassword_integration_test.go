package apppassword

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// tablesWith returns the tables that have a text in any column of a row of the project, also where the column has bytes.
func (w *mailWorld) tablesWith(ctx context.Context, t *testing.T, text string) []string {
	t.Helper()
	rows, err := w.db.Query(ctx, `
		SELECT c.table_name::text FROM information_schema.columns AS c
		JOIN information_schema.tables AS t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
		WHERE c.table_schema = current_schema() AND c.column_name = 'project_id' AND t.table_type = 'BASE TABLE'
		ORDER BY c.table_name`)
	require.NoError(t, err)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)

	var with []string
	for _, table := range tables {
		if mailAsks[bool](ctx, t, w, `SELECT EXISTS (SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` AS r
			WHERE r.project_id = $1 AND (strpos(r::text, $2) > 0 OR strpos(r::text, $3) > 0))`, text, hex.EncodeToString([]byte(text))) {
			with = append(with, table)
		}
	}
	return with
}

func TestAnAppPasswordFromMakingToEnding(t *testing.T) {
	t.Parallel()

	t.Run("made, used and ended", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.address(ctx, t, alice.ID, "alice@example.com")
		made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
		assert.Empty(t, w.tablesWith(ctx, t, secret))
		assert.Equal(t, []string{"app_passwords", "audit_events"}, w.tablesWith(ctx, t, made.ID))

		want := Found{UserID: alice.ID, AppPasswordID: made.ID, TenantID: alice.TenantID}
		assert.Equal(t, want, w.signsIn(ctx, t, "alice@acme.example", secret))
		w.clock.Add(60 * 1000)
		assert.Equal(t, want, w.signsIn(ctx, t, "alice@acme.example", secret))
		assert.Equal(t, mailNow, w.rows(ctx, t)[made.ID].LastUsedAtMs, "two uses in a minute are written once")

		assert.Empty(t, w.signsIn(ctx, t, "alice@example.com", secret))
		found, err := w.Check(mailFrom(ctx, calendarServer), "alice@acme.example", secret)
		require.NoError(t, err)
		assert.Empty(t, found)

		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), made.ID))
		assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", secret))
		assert.Equal(t, []refusal.Reason{
			refusal.MailSignInOtherAddress, refusal.MailSignInOtherService, refusal.MailSignInEnded,
		}, w.reasons())
	})

	for name, tc := range map[string]struct {
		change func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman) error
		reason refusal.Reason
	}{
		"the company turns app passwords off": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman) error {
				t.Helper()
				if _, err := w.rules.Hold(ctx, alice.TenantID); err != nil {
					return err
				}
				w.allow(ctx, t, alice.TenantID, false)
				_, err := w.EndIn(ctx, alice.TenantID)
				return err
			},
			reason: refusal.MailSignInEnded,
		},
		"their place is paused": {
			change: func(ctx context.Context, t *testing.T, w *mailWorld, alice mailHuman) error {
				t.Helper()
				w.place(ctx, t, alice.TenantID, alice.ID, alice.AddressID, identity.PlacePaused)
				return nil
			},
			reason: refusal.MailSignInNoPlace,
		},
		"the company takes the address back": {
			change: func(ctx context.Context, _ *testing.T, w *mailWorld, alice mailHuman) error {
				if _, err := w.d.Users.Lock(ctx, alice.ID); err != nil {
					return err
				}
				if _, err := w.d.Identifiers.End(ctx, []string{alice.AddressID}, "address", alice.TenantID, mailNow); err != nil {
					return err
				}
				_, err := w.End(ctx, alice.AddressID)
				return err
			},
			reason: refusal.MailSignInNobody,
		},
		"their account waits to be deleted": {
			change: func(ctx context.Context, _ *testing.T, w *mailWorld, alice mailHuman) error {
				_, err := w.d.Users.SetDeletion(ctx, alice.ID, mailNow+1000, mailNow)
				return err
			},
			reason: refusal.MailSignInAccountClosed,
		},
	} {
		t.Run("stops when "+name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			alice := w.alice(ctx, t)
			_, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
			require.NotEmpty(t, w.signsIn(ctx, t, "alice@acme.example", secret))

			require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return tc.change(ctx, t, w, alice) }))
			assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", secret))
			assert.Equal(t, []refusal.Reason{tc.reason}, w.reasons())
		})
	}
}

// mailReasons counts the reasons in lines of the log.
func mailReasons(lines []observer.LoggedEntry) map[refusal.Reason]int {
	counts := map[refusal.Reason]int{}
	for _, line := range lines {
		if reason, ok := line.ContextMap()["reason"].(string); ok {
			counts[refusal.Reason(reason)]++
		}
	}
	return counts
}

func TestGuessingAtTheMailDoor(t *testing.T) {
	t.Parallel()
	const guessers, each = 4, 3 * mailMost
	cut := &storetest.Cut{}
	w, ctx := newMailWorld(t, cut.Into, func(c *pgxpool.Config) { c.MaxConns = guessers })
	ctx = mailWays(ctx, func(ways *identity.ProjectWays) { ways.BasicAuth = tenantPasswordToo })
	alice := w.alice(ctx, t)
	w.password(ctx, t, alice.ID, mailCompanyPassword, alice.TenantID)
	made, secret := w.makes(ctx, t, alice.ID, alice.AddressID)
	nobody := identity.NewID() + "@acme.example"

	guess := func(n, i int) string { return fmt.Sprintf("%s guess %d of %d", mailID(ctx, "wrong"), i, n) }
	tried := func(address string) []observer.LoggedEntry {
		for _, err := range mailAtOnce(guessers, func(n int) error {
			for i := range each {
				found, err := w.Check(mailFrom(ctx, mailServer), address, guess(n, i))
				if err != nil {
					return err
				}
				if found != (Found{}) {
					return fmt.Errorf("guess %d of %d was taken", i, n)
				}
			}
			return nil
		}) {
			require.NoError(t, err)
		}
		return w.logs.TakeAll()
	}

	// Of those that read the account before the last one locked it, each compares once more.
	lines := tried("alice@acme.example")
	reasons := mailReasons(lines)
	assert.GreaterOrEqual(t, reasons[refusal.MailSignInWrong], mailMost)
	assert.Less(t, reasons[refusal.MailSignInWrong], mailMost+guessers)
	assert.Equal(t, guessers*each, reasons[refusal.MailSignInWrong]+reasons[refusal.MailSignInLocked])

	h := w.holder(ctx, t, "alice@acme.example", alice.TenantID)
	require.Equal(t, mailNow+mailLockMs, h.LockedUntilMs)
	still, err := w.d.Users.PasswordStill(ctx, alice.ID, h.PasswordHash, mailNow)
	require.NoError(t, err)
	assert.False(t, still, "sign-in takes no password either")
	assert.Equal(t, made.ID, w.signsIn(ctx, t, "alice@acme.example", secret).AppPasswordID, "whoever guesses stops nobody's mail")
	assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", mailCompanyPassword), "this one can be guessed")
	w.clock.Store(h.LockedUntilMs)
	assert.Equal(t, Found{UserID: alice.ID, TenantID: alice.TenantID},
		w.signsIn(ctx, t, "alice@acme.example", mailCompanyPassword), "the lock is over")
	lines = append(lines, w.logs.TakeAll()...)

	w.dummies.Store(0)
	more := tried(nobody)
	assert.Equal(t, map[refusal.Reason]int{refusal.MailSignInNobody: guessers * each}, mailReasons(more))
	assert.EqualValues(t, guessers*each, w.dummies.Load(), "one hash is compared for each")
	lines = append(lines, more...)

	said := func(address string) []string {
		return mailSaid(cut, func() { assert.Empty(t, w.signsIn(ctx, t, address, guess(0, 0))) })
	}
	somebodys := said("alice@acme.example")
	require.NotEmpty(t, somebodys)
	assert.Equal(t, somebodys, said(nobody))

	for _, line := range lines {
		mailSaysNone(t, line.ContextMap(), "@acme.example", mailID(ctx, "wrong"), secret, mailCompanyPassword)
	}
	for _, text := range []string{nobody, strings.TrimSuffix(nobody, "@acme.example"), mailID(ctx, "wrong"), mailCompanyPassword} {
		assert.Empty(t, w.tablesWith(ctx, t, text))
	}
}

func TestTheCompanysPasswordServesToo(t *testing.T) {
	t.Parallel()
	w, plain := newMailWorld(t)
	ctx := mailWays(plain, func(ways *identity.ProjectWays) { ways.BasicAuth = tenantPasswordToo })
	evan := w.evan(ctx, t)
	made, secret := w.makes(ctx, t, evan.ID, evan.AddressID)
	byPassword := Found{UserID: evan.ID, TenantID: evan.TenantID}
	byAppPassword := Found{UserID: evan.ID, AppPasswordID: made.ID, TenantID: evan.TenantID}

	assert.Equal(t, byPassword, w.signsIn(ctx, t, "evan@acme.example", mailCompanyPassword))
	assert.Equal(t, byAppPassword, w.signsIn(ctx, t, "evan@acme.example", secret))

	w.reach.asksMore = map[string]bool{evan.TenantID: true}
	assert.Empty(t, w.signsIn(ctx, t, "evan@acme.example", mailCompanyPassword))
	assert.Equal(t, byAppPassword, w.signsIn(ctx, t, "evan@acme.example", secret))
	assert.Equal(t, []refusal.Reason{refusal.MailSignInTenantForbids}, w.reasons())
	assert.Zero(t, w.wrongs(ctx, t, evan.ID), "it was the right one")
	w.reach.asksMore = nil

	const own = "seven green bottles standing"
	alice := w.person(ctx, t, "alice")
	w.password(ctx, t, alice, own, "")
	w.place(ctx, t, evan.TenantID, alice, w.address(ctx, t, alice, "alice@acme.example"), identity.PlaceActive)
	w.address(ctx, t, alice, "alice@example.com")
	assert.Empty(t, w.signsIn(ctx, t, "alice@acme.example", own))
	assert.Equal(t, 1, w.wrongs(ctx, t, alice))
	assert.Empty(t, w.signsIn(ctx, t, "alice@example.com", own))
	assert.Equal(t, 2, w.wrongs(ctx, t, alice))
	assert.Equal(t, []refusal.Reason{refusal.MailSignInWrong, refusal.MailSignInWrong}, w.reasons())

	assert.Empty(t, w.signsIn(plain, t, "evan@acme.example", mailCompanyPassword))
	assert.Equal(t, []refusal.Reason{refusal.MailSignInWrong}, w.reasons())
	assert.Equal(t, 1, w.wrongs(plain, t, evan.ID))
}
