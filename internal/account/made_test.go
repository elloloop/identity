package account

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// madeHuman puts an account into the tables that a company made, known by a username there, and returns its id. What u
// leaves out is what one has that waits to be set up for the first time.
func (w *profileWorld) madeHuman(ctx context.Context, t *testing.T, tenantID, username string, u identity.User) string {
	t.Helper()
	u.ManagedByTenantID = tenantID
	if u.Name == "" {
		u.Name = "Bob"
	}
	if u.Status == "" {
		u.Status, u.SetupEpoch = identity.StatusInvited, 1
	}
	return w.person(ctx, t, u, profileUsername(username))
}

// madeWorking is an account that was set up a day ago and has a password.
func madeWorking() identity.User {
	return identity.User{
		Status: identity.StatusActive, PasswordHash: profileSecret + " hash", SetUpAtMs: profileStart - profileDay, SetupEpoch: 2,
	}
}

// startAgain is StartAgain as its callers call it.
func (w *profileWorld) startAgain(ctx context.Context, userID, tenantID string) error {
	return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.StartAgain(ctx, userID, tenantID) })
}

// setUp is SetUp as its callers call it.
func (w *profileWorld) setUp(ctx context.Context, userID, name, passwordHash string) (first bool, err error) {
	err = w.db.InTx(ctx, func(ctx context.Context) (err error) {
		first, err = w.s.SetUp(ctx, userID, name, passwordHash)
		return err
	})
	return first, err
}

func TestStartAgain(t *testing.T) {
	t.Parallel()

	t.Run("nothing of before signs in, and what the company gave stays", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		w.company(ctx, t, "Beta", "beta.example")
		who := madeWorking()
		who.TotpRequired, who.PasswordChangeRequired = true, true
		who.FailedLoginCount, who.LockedUntil = 5, profileStart+profileDay
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", who)
		w.gives(ctx, t, bob, profileEmail("bob.example@acme.example"))
		w.gives(ctx, t, bob, profileEmail("bob@beta.example"))
		w.gives(ctx, t, bob, profileEmail("bob@example.com", profileRecovery))
		w.gives(ctx, t, bob, profilePhone("+15550120"))
		w.gives(ctx, t, bob, profileName(identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "subject-1"}))
		w.armed(ctx, t, bob, "a phone")
		for _, kind := range []string{door.HeldPassword, door.HeldAuthenticator, door.HeldRecoveryCodes} {
			require.NoError(t, w.s.mark(ctx, bob, kind, "", acme))
		}
		w.as(ctx, bob)

		require.NoError(t, w.startAgain(ctx, bob, acme))

		kept := w.account(ctx, t, bob)
		assert.Equal(t, identity.StatusInvited, kept.Status)
		assert.Empty(t, kept.PasswordHash)
		assert.False(t, kept.PasswordChangeRequired)
		assert.False(t, kept.TotpRequired)
		assert.Zero(t, kept.FailedLoginCount)
		assert.Zero(t, kept.LockedUntil, "a lock would keep the person from setting it up")
		assert.Equal(t, int64(3), kept.SetupEpoch, "the link from before names a number that is over")
		assert.Equal(t, profileStart-profileDay, kept.SetUpAtMs, "it was set up once, and stays an account people were told of")

		names := w.names(ctx, t, bob)
		assert.Len(t, names, 2)
		assert.Contains(t, names, "bob@acme.example")
		assert.True(t, names["bob.example@acme.example"].IsMain, "mail goes to what is left")
		ended := profileRead[int](ctx, t, w.db, `
			SELECT count(*) FROM identifiers
			WHERE project_id = $1 AND user_id = $2 AND state = 'taken_back' AND taken_back_reason = 'removed' AND taken_back_by_tenant_id = $3`,
			identity.ProjectOf(ctx).ID, bob, acme)
		assert.Equal(t, 4, ended)

		answers, err := w.s.Answers(ctx, bob)
		require.NoError(t, err)
		assert.Empty(t, answers)
		assert.False(t, w.linkOpen(ctx, t, bob))
		assert.Empty(t, w.marksOf(ctx, t, bob), "a mark is about something the account has")

		assert.Equal(t, 1, w.sessions.count(bob), "the sessions are for the caller to end, with its own reason")
		assert.Empty(t, w.events.of(bob))
	})

	for _, tc := range []struct {
		name string
		give func(ctx context.Context, t *testing.T, w *profileWorld, userID string)
	}{
		{"a password", func(ctx context.Context, t *testing.T, w *profileWorld, userID string) {
			t.Helper()
			require.NoError(t, w.s.d.Users.SetPassword(ctx, userID, profileSecret+" hash", false, profileStart))
		}},
		{"a passkey", func(ctx context.Context, t *testing.T, w *profileWorld, userID string) {
			t.Helper()
			w.givePasskey(ctx, t, userID, "a phone")
		}},
		{"an authenticator", func(ctx context.Context, t *testing.T, w *profileWorld, userID string) {
			t.Helper()
			w.giveAuthenticator(ctx, t, userID)
		}},
		{"recovery codes", func(ctx context.Context, t *testing.T, w *profileWorld, userID string) {
			t.Helper()
			w.giveCodes(ctx, t, userID)
		}},
	} {
		t.Run(tc.name+" alone", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			acme := w.company(ctx, t, "Acme", "acme.example")
			who := madeWorking()
			who.PasswordHash = ""
			bob := w.madeHuman(ctx, t, acme, "bob@acme.example", who)
			tc.give(ctx, t, w, bob)
			before, err := w.s.Answers(ctx, bob)
			require.NoError(t, err)
			require.Len(t, before, 1)

			require.NoError(t, w.startAgain(ctx, bob, acme))
			after, err := w.s.Answers(ctx, bob)
			require.NoError(t, err)
			assert.Empty(t, after)
		})
	}

	t.Run("an authenticator that was begun cannot be finished", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		w.begun(ctx, t, bob)
		require.NoError(t, w.startAgain(ctx, bob, acme))
		begun, err := w.s.d.Authenticators.Of(ctx, bob, false)
		require.NoError(t, err)
		assert.Nil(t, begun)
	})

	t.Run("one that waits to be set up already only gets the next number", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", identity.User{})
		require.NoError(t, w.startAgain(ctx, bob, acme))
		kept := w.account(ctx, t, bob)
		assert.Equal(t, identity.StatusInvited, kept.Status)
		assert.Equal(t, int64(2), kept.SetupEpoch)
		assert.Zero(t, kept.SetUpAtMs)
	})

	t.Run("an account this company did not make is a fault, and nothing of it changes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		alice := w.person(ctx, t, identity.User{Name: "Alice", PasswordHash: profileSecret + " hash"}, profileEmail("alice@acme.example"))
		requireProfileFault(t, w.startAgain(ctx, bob, beta))
		requireProfileFault(t, w.startAgain(ctx, alice, acme))
		requireProfileFault(t, w.startAgain(ctx, alice, ""))
		requireProfileFault(t, w.startAgain(ctx, "nobody", acme))
		for _, who := range []string{bob, alice} {
			kept := w.account(ctx, t, who)
			assert.Equal(t, identity.StatusActive, kept.Status)
			assert.NotEmpty(t, kept.PasswordHash)
		}
	})
}

func TestNotOfCompany(t *testing.T) {
	t.Parallel()
	name := func(id, kind, tenantID string) store.ControlledIdentifier {
		return store.ControlledIdentifier{Identifier: identity.Identifier{ID: id, Kind: kind}, TenantID: tenantID}
	}
	foreign := notOfCompany([]store.ControlledIdentifier{
		name("its username", identity.KindUsername, ""),
		name("its address", identity.KindEmail, "acme"),
		name("an address of another company", identity.KindEmail, "beta"),
		name("an address of nobody's", identity.KindEmail, ""),
		name("a phone", identity.KindPhone, ""),
		name("an account at a provider", identity.KindProvider, "acme"),
		name("a company's sign-in", identity.KindCompany, "acme"),
	}, "acme")
	ids := make([]string, 0, len(foreign))
	for _, row := range foreign {
		ids = append(ids, row.ID)
	}
	assert.Equal(t, []string{
		"an address of another company", "an address of nobody's", "a phone", "an account at a provider", "a company's sign-in",
	}, ids)
	assert.Empty(t, notOfCompany(nil, "acme"))
}

func TestNextSetup(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example")

	t.Run("one above the last", func(t *testing.T) {
		t.Parallel()
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", identity.User{})
		for _, want := range []int64{2, 3, 4} {
			epoch, err := w.s.NextSetup(ctx, bob)
			require.NoError(t, err)
			assert.Equal(t, want, epoch)
			assert.Equal(t, want, w.account(ctx, t, bob).SetupEpoch)
		}
	})

	t.Run("an active account stays active, with its password", func(t *testing.T) {
		t.Parallel()
		eve := w.madeHuman(ctx, t, acme, "eve@acme.example", madeWorking())
		epoch, err := w.s.NextSetup(ctx, eve)
		require.NoError(t, err)
		assert.Equal(t, int64(3), epoch)
		kept := w.account(ctx, t, eve)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.NotEmpty(t, kept.PasswordHash)
		assert.Equal(t, profileStart-profileDay, kept.SetUpAtMs)
	})

	t.Run("an account no company made is a fault", func(t *testing.T) {
		t.Parallel()
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		for _, who := range []string{alice, "nobody"} {
			_, err := w.s.NextSetup(ctx, who)
			requireProfileFault(t, err)
		}
		assert.Zero(t, w.account(ctx, t, alice).SetupEpoch)
	})
}

func TestSetUp(t *testing.T) {
	t.Parallel()
	const hash = profileSecret + " new hash"

	t.Run("the first time is told of, and again after a reset is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		w.policy.AddressDomain = "accounts.example"
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", identity.User{})

		first, err := w.setUp(ctx, bob, "Bob Example", hash)
		require.NoError(t, err)
		assert.True(t, first)
		kept := w.account(ctx, t, bob)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.Equal(t, "Bob Example", kept.Name)
		assert.Equal(t, hash, kept.PasswordHash)
		assert.Equal(t, w.clock.Load(), kept.SetUpAtMs)
		assert.Equal(t, int64(2), kept.SetupEpoch, "the link that set it up is worth nothing any more")
		assert.Equal(t, "bob@accounts.example", kept.AccountAddress)
		assert.Equal(t, map[string]string{door.HeldPassword: acme}, w.marksOf(ctx, t, bob))
		assert.Equal(t, []string{eventCreated}, w.events.of(bob))

		w.passes(profileDay)
		require.NoError(t, w.startAgain(ctx, bob, acme))
		first, err = w.setUp(ctx, bob, "", hash)
		require.NoError(t, err)
		assert.False(t, first)
		kept = w.account(ctx, t, bob)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.Equal(t, "Bob Example", kept.Name, "an empty name leaves the one there is")
		assert.Equal(t, w.clock.Load()-profileDay, kept.SetUpAtMs)
		assert.Equal(t, []string{eventCreated}, w.events.of(bob))
	})

	t.Run("ten at once set it up once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", identity.User{})
		done := 0
		for _, err := range profileAtOnce(10, func(int) error {
			_, err := w.setUp(ctx, bob, "Bob", hash)
			return err
		}) {
			if err == nil {
				done++
				continue
			}
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
		}
		assert.Equal(t, 1, done)
		assert.Equal(t, []string{eventCreated}, w.events.of(bob))
	})

	t.Run("without a password", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", identity.User{})
		first, err := w.setUp(ctx, bob, "", "")
		require.NoError(t, err)
		assert.True(t, first)
		kept := w.account(ctx, t, bob)
		assert.Equal(t, identity.StatusActive, kept.Status)
		assert.Equal(t, "Bob", kept.Name)
		assert.Empty(t, kept.PasswordHash)
		assert.Empty(t, kept.AccountAddress, "this project issues no addresses")
		assert.Empty(t, w.marksOf(ctx, t, bob))
	})

	t.Run("the password of somebody the product invited is their own", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", Status: identity.StatusInvited}, profileEmail("alice@example.com"))
		first, err := w.setUp(ctx, alice, "Alice Example", hash)
		require.NoError(t, err)
		assert.True(t, first)
		assert.Equal(t, hash, w.account(ctx, t, alice).PasswordHash)
		assert.Empty(t, w.marksOf(ctx, t, alice))
		assert.Equal(t, []string{eventCreated}, w.events.of(alice))
	})

	for _, status := range []string{identity.StatusActive, identity.StatusDeactivated} {
		t.Run("one that is "+status+" does not wait for it", func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			alice := w.person(ctx, t, identity.User{Name: "Alice", Status: status, PasswordHash: "before"})
			_, err := w.setUp(ctx, alice, "Eve", hash)
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.AccountStateUnsuited)
			kept := w.account(ctx, t, alice)
			assert.Equal(t, "Alice", kept.Name)
			assert.Equal(t, "before", kept.PasswordHash)
			assert.Empty(t, w.events.of(alice))
		})
	}

	t.Run("one that is not there", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.setUp(ctx, "nobody", "Bob", hash)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}
