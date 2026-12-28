package directory

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The address somebody has in these tests, and the one their directory gives them.
const (
	moveOld = "alice@acme.example"
	moveNew = "alice.adams@acme.example"
)

// moveTold gives somebody of Acme's directory a new address as one message of it.
func moveTold(ctx context.Context, w *leavingWorld, id, address string) (identity.DirectoryHuman, error) {
	return w.does(ctx, id, func(ctx context.Context, row identity.DirectoryHuman) (identity.DirectoryHuman, error) {
		to, err := w.names.Typed(ctx, identity.KindEmail, address)
		if err != nil {
			return row, err
		}
		return w.moveTo(ctx, row, to)
	})
}

// moveHeld returns who has an address, or empty.
func moveHeld(ctx context.Context, t *testing.T, w *leavingWorld, address string) string {
	t.Helper()
	name, err := w.names.Typed(ctx, identity.KindEmail, address)
	require.NoError(t, err)
	holder, err := w.accounts.Holder(ctx, name)
	require.NoError(t, err)
	if holder == nil {
		return ""
	}
	return holder.UserID
}

// moveCode sends a code to an address and returns the id of the proof it is for.
func moveCode(ctx context.Context, t *testing.T, w *leavingWorld, address string) string {
	t.Helper()
	id := identity.NewID()
	require.NoError(t, store.NewProofAttempts(w.db).Insert(ctx, identity.ProofAttempt{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, Use: "sign_in", Way: "email_code", Kind: identity.KindEmail, Value: address,
		SecretSHA256: digestOf("123456"), CreatedAtMs: w.clock.Load() - 1000, ExpiresAtMs: w.clock.Load() + 600_000,
	}))
	return id
}

// moveOpens says whether a code that was sent can still be used.
func moveOpens(ctx context.Context, t *testing.T, w *leavingWorld, id string) bool {
	t.Helper()
	attempt, err := store.NewProofAttempts(w.db).Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, attempt)
	return attempt.ExpiresAtMs > w.clock.Load()
}

func TestMoveTo(t *testing.T) {
	t.Parallel()

	t.Run("moved", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		row, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID), "what is returned is what is kept")
		assert.Equal(t, moveNew, row.Address)
		assert.Equal(t, "acme.example", row.Domain)
		assert.Equal(t, was.UserID, row.UserID)
		assert.NotEqual(t, was.IdentifierID, row.IdentifierID)
		assert.Equal(t, leavingNow, row.AskedAtMs, "they count for the limit")
		assert.True(t, row.Active)
		assert.Empty(t, row.Waiting)
		assert.Empty(t, row.AskedAddress)

		place, err := w.members.rows.Get(ctx, was.ProjectID, w.acme, was.UserID)
		require.NoError(t, err)
		assert.Equal(t, row.IdentifierID, place.IdentifierID)
		assert.Equal(t, identity.PlaceActive, place.Status)
		assert.Equal(t, []string{moveNew + " active"}, w.addressesNow(ctx, t, was.UserID))

		lines := w.auditLines(ctx, t, "")
		require.Len(t, lines, 1)
		assert.Equal(t, lineMember, lines[0].EventType)
		assert.Equal(t, w.acme, lines[0].TenantID)
		assert.Equal(t, was.UserID, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"what":"address","changes":[{"field":"through"}]}`, string(lines[0].Details), "neither address is in it")
	})

	for _, c := range []struct {
		name   string
		to     string
		own    bool
		code   connect.Code
		reason refusal.Reason
	}{
		{"on an account a person made", moveNew, true, connect.CodePermissionDenied, refusal.DirectoryAccountOfHuman},
		{"to an address elsewhere", "alice@home.example", false, connect.CodeInvalidArgument, refusal.DirectoryAddressOffDomain},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			ctx = w.limits(ctx, 0) // Whoever may not be moved does not wait for it either.
			var was identity.DirectoryHuman
			if c.own {
				was, _ = w.joins(ctx, t, w.acme, moveOld, identity.RoleMember)
			} else {
				was = w.hires(ctx, t, w.acme, moveOld)
			}
			before := w.everything(ctx, t)
			_, err := moveTold(ctx, w, was.ID, c.to)
			saidRefused(t, err, c.code, c.reason)
			assert.Equal(t, before, w.everything(ctx, t))
		})
	}

	t.Run("past the limit", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.limits(ctx, 0)
		was := w.hires(ctx, t, w.acme, moveOld)
		row, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, row, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, waitsForAddress, row.Waiting)
		assert.Equal(t, moveNew, row.AskedAddress)
		assert.Equal(t, "acme.example", row.AskedDomain)
		assert.Equal(t, moveOld, row.Address, "they keep the one they have")
		assert.True(t, row.Active)
		assert.Equal(t, []string{moveOld + " active"}, w.addressesNow(ctx, t, was.UserID))
		assert.Empty(t, w.auditLines(ctx, t, ""))

		w.clock.Add(1)
		before := w.everything(ctx, t)
		again, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, row, again)
		assert.Equal(t, before, w.everything(ctx, t), "the same address again changes nothing")
	})

	t.Run("the same new address again", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		row, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		w.clock.Add(1)
		before := w.everything(ctx, t)
		again, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, row, again)
		assert.Equal(t, before, w.everything(ctx, t))
	})

	t.Run("the address under another name of the same domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		main, err := w.domains.Control(ctx, "acme.example")
		require.NoError(t, err)
		w.verifies(ctx, t, w.acme, "acme.test", main.ID)
		row, err := moveTold(ctx, w, was.ID, "alice@acme.test")
		require.NoError(t, err)
		assert.Equal(t, was, row, "it is the same mailbox")
	})
}

func TestMayMove(t *testing.T) {
	t.Parallel()
	// somebody gives an address to somebody else, who has an account.
	somebody := func(address string, change ...func(*identity.Identifier)) func(context.Context, *testing.T, *leavingWorld, *identity.DirectoryHuman) {
		return func(ctx context.Context, t *testing.T, w *leavingWorld, _ *identity.DirectoryHuman) {
			t.Helper()
			w.gives(ctx, t, w.addAccount(ctx, t, ""), address, change...)
		}
	}
	for _, c := range []struct {
		name   string
		to     string
		before func(ctx context.Context, t *testing.T, w *leavingWorld, row *identity.DirectoryHuman)
		code   connect.Code
		reason refusal.Reason // empty where they may
	}{
		{name: "an address nobody has", to: moveNew},
		{name: "one somebody typed in and never proved", to: moveNew, before: somebody(moveNew, leavingTyped)},
		{
			name: "their own second address", to: moveNew,
			before: func(ctx context.Context, t *testing.T, w *leavingWorld, row *identity.DirectoryHuman) {
				t.Helper()
				w.gives(ctx, t, row.UserID, moveNew, leavingProved)
			},
		},
		{
			name: "one under another name of a domain", to: "alice.adams@acme.test",
			before: func(ctx context.Context, t *testing.T, w *leavingWorld, _ *identity.DirectoryHuman) {
				t.Helper()
				main, err := w.domains.Control(ctx, "acme.example")
				require.NoError(t, err)
				w.verifies(ctx, t, w.acme, "acme.test", main.ID)
			},
		},
		{
			name: "the account is a person's own", to: moveNew,
			before: func(ctx context.Context, t *testing.T, w *leavingWorld, row *identity.DirectoryHuman) {
				t.Helper()
				row.UserID = w.addAccount(ctx, t, "")
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAccountOfHuman,
		},
		{
			name: "the account is another company's", to: moveNew,
			before: func(ctx context.Context, t *testing.T, w *leavingWorld, row *identity.DirectoryHuman) {
				t.Helper()
				row.UserID = w.addAccount(ctx, t, w.beta)
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAccountOfHuman,
		},
		{
			name: "the account is gone", to: moveNew,
			before: func(_ context.Context, _ *testing.T, _ *leavingWorld, row *identity.DirectoryHuman) {
				row.UserID = identity.NewID()
			},
			code: connect.CodePermissionDenied, reason: refusal.DirectoryAccountOfHuman,
		},
		{
			name: "a domain that nobody verified", to: "alice@home.example",
			code: connect.CodeInvalidArgument, reason: refusal.DirectoryAddressOffDomain,
		},
		{
			name: "another company's domain", to: "alice@beta.example",
			code: connect.CodeInvalidArgument, reason: refusal.DirectoryAddressOffDomain,
		},
		{
			name: "somebody else of the directory has it", to: moveNew,
			before: func(ctx context.Context, t *testing.T, w *leavingWorld, _ *identity.DirectoryHuman) {
				t.Helper()
				w.sends(ctx, t, w.acme, moveNew)
			},
			code: connect.CodeAlreadyExists, reason: refusal.DirectoryHumanTwice,
		},
		{
			name: "somebody proved it", to: moveNew, before: somebody(moveNew, leavingProved),
			code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld,
		},
		{
			name: "a company gave it out and nobody proved it", to: moveNew, before: somebody(moveNew),
			code: connect.CodeAlreadyExists, reason: refusal.DirectoryAddressHeld,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newLeaving(t)
			row := w.hires(ctx, t, w.acme, moveOld)
			if c.before != nil {
				c.before(ctx, t, w, &row)
			}
			to, err := w.names.Typed(ctx, identity.KindEmail, c.to)
			require.NoError(t, err)
			err = w.mayMove(ctx, row, to)
			if c.reason == "" {
				require.NoError(t, err)
				return
			}
			says := saidRefused(t, err, c.code, c.reason)
			assert.NotContains(t, says, "alice", "it repeats no address")
			if c.reason == refusal.DirectoryAddressHeld {
				assert.Equal(t, "This address cannot be used.", says, "and does not say that somebody has it")
			}
		})
	}
}

func TestMoveNow(t *testing.T) {
	t.Parallel()

	t.Run("the password opens the account at the new address, and the old one opens nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		require.NoError(t, store.NewUsers(w.db).SetPassword(ctx, was.UserID, "the hash of a password", false, 1))
		before, other := moveCode(ctx, t, w, moveOld), moveCode(ctx, t, w, "bob@acme.example")
		_, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)

		assert.Equal(t, was.UserID, moveHeld(ctx, t, w, moveNew))
		assert.Empty(t, moveHeld(ctx, t, w, moveOld))
		user, err := w.users.Get(ctx, was.UserID)
		require.NoError(t, err)
		assert.Equal(t, "the hash of a password", user.PasswordHash)
		assert.False(t, moveOpens(ctx, t, w, before), "a code on its way to the old one opens nothing")
		assert.True(t, moveOpens(ctx, t, w, other))
	})

	t.Run("a place elsewhere by the old address is paused", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		by := w.gives(ctx, t, w.addAccount(ctx, t, w.acme), moveOld, leavingProved)
		w.seats(ctx, t, w.acme, by, identity.RoleMember)
		w.seats(ctx, t, w.beta, by, identity.RoleGuest)
		was := w.sends(ctx, t, w.acme, moveOld, leavingIs(by))
		_, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, "member active", w.placeNow(ctx, t, w.acme, was.UserID))
		assert.Equal(t, "guest paused address_taken_back", w.placeNow(ctx, t, w.beta, was.UserID))
	})

	t.Run("one who never proved the new address loses it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was, other := w.hires(ctx, t, w.acme, moveOld), w.addAccount(ctx, t, "")
		w.gives(ctx, t, other, moveNew, leavingTyped)
		w.gives(ctx, t, other, "somebody@home.example", leavingProved)
		code := moveCode(ctx, t, w, moveNew)
		_, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, was.UserID, moveHeld(ctx, t, w, moveNew))
		assert.Equal(t, []string{"somebody@home.example active"}, w.addressesNow(ctx, t, other))
		assert.False(t, moveOpens(ctx, t, w, code), "their own code for it proves nothing any more")
	})

	t.Run("somebody proved the new address meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t, leavingConns)
		was, other := w.hires(ctx, t, w.acme, moveOld), w.addAccount(ctx, t, "")
		w.keeper.before = func() error {
			name, err := w.names.Typed(ctx, identity.KindEmail, moveNew)
			if err != nil {
				return err
			}
			row, err := w.accounts.row(ctx, other, name)
			if err != nil {
				return err
			}
			leavingProved(&row)
			_, err = w.accounts.rows.Insert(ctx, row)
			return err
		}
		_, err := moveTold(ctx, w, was.ID, moveNew)
		saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryAddressHeld)
		assert.Equal(t, was, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, []string{moveOld + " active"}, w.addressesNow(ctx, t, was.UserID))
		assert.Equal(t, other, moveHeld(ctx, t, w, moveNew))
	})

	t.Run("the company gave the domain up meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t, leavingConns)
		was := w.hires(ctx, t, w.acme, moveOld)
		w.verifies(ctx, t, w.acme, "acme.test", "")
		w.members.before = func() error { return w.givesUp(ctx, "acme.test") }
		_, err := moveTold(ctx, w, was.ID, "alice@acme.test")
		saidRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryAddressOffDomain)
		assert.Equal(t, was, w.humanNow(ctx, t, was.ID))
		assert.Equal(t, []string{moveOld + " active"}, w.addressesNow(ctx, t, was.UserID))
		assert.Empty(t, w.auditLines(ctx, t, ""))
	})

	t.Run("the old address sent as a new joiner right after is a new account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		_, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		now := leaveSentNew(ctx, t, w, moveOld)
		assert.NotEqual(t, was.ID, now.ID)
		assert.NotEmpty(t, now.UserID)
		assert.NotEqual(t, was.UserID, now.UserID)
		assert.Equal(t, now.UserID, moveHeld(ctx, t, w, moveOld))
		assert.Equal(t, was.UserID, moveHeld(ctx, t, w, moveNew))
	})

	t.Run("a place that hangs on another name of the person", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		userID := w.addAccount(ctx, t, w.acme)
		w.gives(ctx, t, userID, moveOld)
		by := identity.Identifier{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: identity.KindUsername, Value: "alice",
			Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: 1, AddedAtMs: 1,
		}
		added, err := w.accounts.rows.Insert(ctx, by)
		require.NoError(t, err)
		require.True(t, added)
		w.seats(ctx, t, w.acme, by, identity.RoleMember)
		was := w.sends(ctx, t, w.acme, moveOld, leavingIs(by))
		row, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice active", moveNew + " active"}, w.addressesNow(ctx, t, userID), "only the address is replaced")
		assert.NotEqual(t, by.ID, row.IdentifierID, "the place hangs on it from now on")
	})

	t.Run("somebody who is switched off", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		_, err := leaveOff(ctx, w, was.ID, true)
		require.NoError(t, err)
		row, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		assert.False(t, row.Active)
		assert.Equal(t, []string{moveNew + " suspended"}, w.addressesNow(ctx, t, was.UserID), "the new address opens nothing either")
		assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, was.UserID))
	})

	t.Run("no address is written anywhere but in the tables", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		was := w.hires(ctx, t, w.acme, moveOld)
		_, err := moveTold(ctx, w, was.ID, moveNew)
		require.NoError(t, err)
		written := w.written(ctx, t)
		assert.False(t, strings.Contains(written, moveOld) || strings.Contains(written, moveNew), written)
	})
}

// Whoever gives a domain up or proves it holds its name, so a move onto it at that moment waits, and is then not made.
func TestMoveNowMeetsADomainThatGoes(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t, leavingConns)
	was := w.hires(ctx, t, w.acme, moveOld)
	w.verifies(ctx, t, w.acme, "acme.test", "")
	to, err := w.names.Typed(ctx, identity.KindEmail, "alice@acme.test")
	require.NoError(t, err)
	changed := w.waitsFor(ctx, t,
		func(ctx context.Context) error {
			if err := w.domains.HoldName(ctx, "acme.test"); err != nil {
				return err
			}
			return w.givesUp(ctx, "acme.test")
		},
		func() int {
			err := w.db.InTx(ctx, func(ctx context.Context) error {
				_, err := w.moveNow(ctx, was, to)
				return err
			})
			if errors.Is(err, errChanged) {
				return 1
			}
			return 0
		})
	assert.Equal(t, 1, changed)
	assert.Equal(t, was, w.humanNow(ctx, t, was.ID))
	assert.Equal(t, []string{moveOld + " active"}, w.addressesNow(ctx, t, was.UserID))
}

func TestMoveKeepsADigestAlone(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	ctx = w.digests(ctx, "key two", "key one")
	was := w.hires(ctx, t, w.acme, moveOld)
	row, err := moveTold(ctx, w, was.ID, moveNew)
	require.NoError(t, err)
	assert.Equal(t, leavingDigest("key two", moveNew), row.Address)
	assert.Equal(t, was.UserID, moveHeld(ctx, t, w, moveNew))
	assert.Empty(t, moveHeld(ctx, t, w, moveOld))
	assert.NotContains(t, w.everything(ctx, t), "@acme.example")
}
