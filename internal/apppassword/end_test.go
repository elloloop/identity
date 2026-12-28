package apppassword

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestList(t *testing.T) {
	t.Parallel()

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		got, err := w.List(mailBy(ctx, w.person(ctx, t, "alice")))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("two with their addresses, the newest first", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		w.issued(ctx, t, alice.ID, "alice@accounts.example.com")
		bob := w.person(ctx, t, "bob")
		w.makes(ctx, t, bob, w.address(ctx, t, bob, "bob@example.com"))

		first, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		w.clock.Add(1)
		second, _ := w.makes(ctx, t, alice.ID, "")

		got, err := w.List(mailBy(ctx, alice.ID))
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, []string{second.ID, first.ID}, []string{got[0].ID, got[1].ID})
		assert.Equal(t, []string{"alice@accounts.example.com", "alice@acme.example"}, []string{got[0].Address, got[1].Address})
	})

	t.Run("one that ended is left out", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		ended, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		stays, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), ended.ID))

		got, err := w.List(mailBy(ctx, alice.ID))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, stays.ID, got[0].ID)
	})

	t.Run("with the project's switch off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)

		off := mailWays(ctx, func(ways *identity.ProjectWays) { ways.AppPasswords = false })
		got, err := w.List(mailBy(off, alice.ID))
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, made.ID, got[0].ID)
		require.NoError(t, w.Revoke(mailBy(off, alice.ID), made.ID), "what is there can be ended")
	})
}

func TestRevoke(t *testing.T) {
	t.Parallel()

	t.Run("live, and again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		stays, _ := w.makes(ctx, t, alice.ID, alice.AddressID)

		w.clock.Add(1000)
		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), made.ID))
		w.clock.Add(1000)
		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), made.ID))

		rows := w.rows(ctx, t)
		assert.Equal(t, mailNow+1000, rows[made.ID].EndedAtMs, "it keeps the time it ended at")
		assert.Zero(t, rows[stays.ID].EndedAtMs)
		assert.Equal(t, []string{mailLine(alice.TenantID, made.AppPassword)}, w.lines(ctx, t, "app_password_ended"))
	})

	t.Run("the line is the company's that controls the address now", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.person(ctx, t, "alice")
		w.issued(ctx, t, alice, "alice@accounts.example.com")
		issued, _ := w.makes(ctx, t, alice, "")
		own, _ := w.makes(ctx, t, alice, w.address(ctx, t, alice, "alice@example.com"))
		later, _ := w.makes(ctx, t, alice, w.address(ctx, t, alice, "alice@acme.example"))
		acme := w.company(ctx, t, "acme", "acme.example", true)

		for _, made := range []store.AppPasswordFor{issued, own, later} {
			require.NoError(t, w.Revoke(mailBy(ctx, alice), made.ID))
			w.clock.Add(1)
		}
		assert.Equal(t, []string{
			mailLine("", issued.AppPassword), mailLine("", own.AppPassword), mailLine(acme, later.AppPassword),
		}, w.lines(ctx, t, "app_password_ended"))
	})

	t.Run("a company may control the domain the project issues on", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.person(ctx, t, "alice")
		w.issued(ctx, t, alice, "alice@acme.example")
		made, _ := w.makes(ctx, t, alice, "")
		acme := w.company(ctx, t, "acme", "acme.example", true)

		require.NoError(t, w.Revoke(mailBy(ctx, alice), made.ID))
		assert.Equal(t, []string{mailLine(acme, made.AppPassword)}, w.lines(ctx, t, "app_password_ended"))
	})

	t.Run("one whose address is no longer theirs", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		w.does(ctx, t, `UPDATE app_passwords SET identifier_id = 'gone' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, made.ID)

		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), made.ID))
		assert.Equal(t, mailNow, w.rows(ctx, t)[made.ID].EndedAtMs)
		assert.Len(t, w.lines(ctx, t, "app_password_ended"), 1)
	})

	t.Run("another's and an unknown one read the same", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice, bob := w.alice(ctx, t), w.person(ctx, t, "bob")
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)

		others := w.Revoke(mailBy(ctx, bob), made.ID)
		mailRefused(t, others, connect.CodeNotFound, refusal.AppPasswordUnknown)
		unknown := w.Revoke(mailBy(ctx, bob), "nowhere")
		mailRefused(t, unknown, connect.CodeNotFound, refusal.AppPasswordUnknown)
		assert.Equal(t, unknown.Error(), others.Error())
		assert.Zero(t, w.rows(ctx, t)[made.ID].EndedAtMs)
		assert.Empty(t, w.lines(ctx, t, "app_password_ended"))
	})

	t.Run("no id", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		err := w.Revoke(mailBy(ctx, w.person(ctx, t, "alice")), "")
		mailRefused(t, err, connect.CodeInvalidArgument, refusal.AppPasswordUnknown)
	})

	t.Run("one line for two requests at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)

		// The clock stands still, so both have the same time.
		for _, err := range mailAtOnce(2, func(int) error { return w.Revoke(mailBy(ctx, alice.ID), made.ID) }) {
			require.NoError(t, err)
		}
		assert.Len(t, w.lines(ctx, t, "app_password_ended"), 1)
	})

	t.Run("without its line it does not end", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		w.events.fault = errMailFault
		require.ErrorIs(t, w.Revoke(mailBy(ctx, alice.ID), made.ID), errMailFault)
		assert.Zero(t, w.rows(ctx, t)[made.ID].EndedAtMs)
	})
}

// mailEnds runs End or EndIn in a transaction, as their callers do, and returns how many ended.
func mailEnds(ctx context.Context, t *testing.T, w *mailWorld, end func(ctx context.Context) (int, error)) int {
	t.Helper()
	var ended int
	require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		ended, err = end(ctx)
		return err
	}))
	return ended
}

func TestEnd(t *testing.T) {
	t.Parallel()

	t.Run("two, and ended already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		first, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		second, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		other, _ := w.makes(ctx, t, alice.ID, w.address(ctx, t, alice.ID, "alice@example.com"))
		end := func(ctx context.Context) (int, error) { return w.End(ctx, alice.AddressID) }

		w.clock.Add(1000)
		assert.Equal(t, 2, mailEnds(ctx, t, w, end))
		w.clock.Add(1000)
		assert.Equal(t, 0, mailEnds(ctx, t, w, end))

		rows := w.rows(ctx, t)
		assert.Equal(t, mailNow+1000, rows[first.ID].EndedAtMs)
		assert.Equal(t, mailNow+1000, rows[second.ID].EndedAtMs)
		assert.Zero(t, rows[other.ID].EndedAtMs)
		assert.Empty(t, w.lines(ctx, t, "app_password_ended"), "the caller writes the line")
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		assert.Equal(t, 0, mailEnds(ctx, t, w, func(ctx context.Context) (int, error) { return w.End(ctx, alice.AddressID) }))
	})

	t.Run("an empty id is an error", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.person(ctx, t, "alice")
		w.issued(ctx, t, alice, "alice@accounts.example.com")
		made, _ := w.makes(ctx, t, alice, "")
		_, err := w.End(ctx, "")
		require.ErrorIs(t, err, errNothingNamed)
		assert.Zero(t, w.rows(ctx, t)[made.ID].EndedAtMs)
	})

	t.Run("rolled back with the caller's transaction", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		made, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
			ended, err := w.End(ctx, alice.AddressID)
			require.NoError(t, err)
			assert.Equal(t, 1, ended)
			return errMailFault
		}), errMailFault)
		assert.Zero(t, w.rows(ctx, t)[made.ID].EndedAtMs)
	})
}

func TestEndIn(t *testing.T) {
	t.Parallel()

	t.Run("two people of the company and an address elsewhere", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice, bob := w.alice(ctx, t), w.person(ctx, t, "bob")
		bobAtAcme := w.address(ctx, t, bob, "bob@acme.example")
		w.place(ctx, t, alice.TenantID, bob, bobAtAcme, identity.PlaceActive)
		hers, _ := w.makes(ctx, t, alice.ID, alice.AddressID)
		theirs, _ := w.makes(ctx, t, bob, bobAtAcme)
		elsewhere, _ := w.makes(ctx, t, bob, w.address(ctx, t, bob, "bob@example.com"))

		w.clock.Add(1000)
		assert.Equal(t, 2, mailEnds(ctx, t, w, func(ctx context.Context) (int, error) { return w.EndIn(ctx, alice.TenantID) }))
		rows := w.rows(ctx, t)
		assert.Equal(t, mailNow+1000, rows[hers.ID].EndedAtMs)
		assert.Equal(t, mailNow+1000, rows[theirs.ID].EndedAtMs)
		assert.Zero(t, rows[elsewhere.ID].EndedAtMs)
		assert.Empty(t, w.lines(ctx, t, "app_password_ended"), "the caller writes the line")
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		alice := w.alice(ctx, t)
		assert.Equal(t, 0, mailEnds(ctx, t, w, func(ctx context.Context) (int, error) { return w.EndIn(ctx, alice.TenantID) }))
	})

	t.Run("an empty id is an error", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t)
		_, err := w.EndIn(ctx, "")
		require.ErrorIs(t, err, errNothingNamed)
	})

	t.Run("one made while the rule is held is refused after", func(t *testing.T) {
		t.Parallel()
		w, ctx := newMailWorld(t, mailConns)
		alice := w.alice(ctx, t)
		w.makes(ctx, t, alice.ID, alice.AddressID)

		err := w.meanwhile(ctx, t, func(ctx context.Context) error {
			if _, err := w.rules.Hold(ctx, alice.TenantID); err != nil {
				return err
			}
			w.allow(ctx, t, alice.TenantID, false)
			ended, err := w.EndIn(ctx, alice.TenantID)
			assert.Equal(t, 1, ended)
			return err
		}, func() error {
			_, _, err := w.Create(mailBy(ctx, alice.ID), Wanted{Name: "Laptop", IdentifierID: alice.AddressID, Resource: mailResource})
			return err
		})
		mailRefused(t, err, connect.CodeFailedPrecondition, refusal.AppPasswordNotAllowedThere)
		assert.Len(t, w.rows(ctx, t), 1)
	})
}

func TestMove(t *testing.T) {
	t.Parallel()

	// arrange gives Alice two addresses, which come to name one, and Bob one, each with a live app password. The first of
	// Alice's has one that ended too.
	type names struct{ from, to, bobs string }
	arrange := func(t *testing.T) (*mailWorld, context.Context, names) {
		t.Helper()
		w, ctx := newMailWorld(t)
		alice, bob := w.alice(ctx, t), w.person(ctx, t, "bob")
		who := names{
			from: alice.AddressID, to: w.address(ctx, t, alice.ID, "alice@acme-mail.example"),
			bobs: w.address(ctx, t, bob, "bob@example.com"),
		}
		w.makes(ctx, t, alice.ID, who.from)
		ended, _ := w.makes(ctx, t, alice.ID, who.from)
		require.NoError(t, w.Revoke(mailBy(ctx, alice.ID), ended.ID))
		w.makes(ctx, t, alice.ID, who.to)
		w.makes(ctx, t, bob, who.bobs)
		return w, ctx, who
	}

	t.Run("live and ended", func(t *testing.T) {
		t.Parallel()
		w, ctx, who := arrange(t)
		want := w.rows(ctx, t)
		for id, row := range want {
			if row.IdentifierID == who.from {
				row.IdentifierID = who.to
				want[id] = row
			}
		}
		lines := w.lines(ctx, t, "app_password_ended")
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.Move(ctx, who.from, who.to) }))
		assert.Equal(t, want, w.rows(ctx, t), "the digest, the times and the account stay")
		assert.Equal(t, lines, w.lines(ctx, t, "app_password_ended"))
	})

	for name, move := range map[string]func(names) (from, to string){
		"another account's identifier moves nothing": func(who names) (from, to string) { return who.from, who.bobs },
		"none": func(who names) (from, to string) { return "nowhere", who.to },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx, who := arrange(t)
			was := w.rows(ctx, t)
			from, to := move(who)
			require.NoError(t, w.Move(ctx, from, to))
			assert.Equal(t, was, w.rows(ctx, t))
		})
	}

	t.Run("an empty id is an error", func(t *testing.T) {
		t.Parallel()
		w, ctx, who := arrange(t)
		was := w.rows(ctx, t)
		require.ErrorIs(t, w.Move(ctx, "", who.to), errNothingNamed)
		require.ErrorIs(t, w.Move(ctx, who.from, ""), errNothingNamed)
		assert.Equal(t, was, w.rows(ctx, t))
	})

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		w, ctx, who := arrange(t)
		was := w.rows(ctx, t)
		require.NoError(t, w.Move(identity.WithProject(ctx, identity.Project{ID: "another"}), who.from, who.to))
		assert.Equal(t, was, w.rows(ctx, t))
	})

	t.Run("rolled back with the caller's transaction", func(t *testing.T) {
		t.Parallel()
		w, ctx, who := arrange(t)
		was := w.rows(ctx, t)
		require.ErrorIs(t, w.db.InTx(ctx, func(ctx context.Context) error {
			require.NoError(t, w.Move(ctx, who.from, who.to))
			return errMailFault
		}), errMailFault)
		assert.Equal(t, was, w.rows(ctx, t))
	})
}
