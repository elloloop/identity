package account

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// namesGoogle is an account at Google of somebody's, that last named an address.
func namesGoogle(subject, address string, change ...func(*identity.Identifier)) identity.Identifier {
	n := namesAtGoogle(subject, address)
	return profileName(identity.Identifier{
		Kind: n.Kind, Source: n.Source, Value: n.Value, Address: n.Address, Domain: n.Domain,
	}, change...)
}

// takenOff ends an identifier for a company, or for its holder where no company is named.
func (w *namesWorld) takenOff(ctx context.Context, t *testing.T, id, tenantID string) {
	t.Helper()
	ended, err := w.s.d.Identifiers.End(ctx, []string{id}, "", tenantID, w.clock.Load())
	require.NoError(t, err)
	require.Len(t, ended, 1)
}

func TestHolderOfName(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")
	holder := func(ctx context.Context, t *testing.T, n identity.Name) *identity.Identifier {
		t.Helper()
		found, err := w.s.Holder(ctx, n)
		require.NoError(t, err)
		return found
	}

	for _, state := range []string{
		identity.IdentifierUnproved, identity.IdentifierActive, identity.IdentifierOffered, identity.IdentifierSuspended,
	} {
		t.Run(state, func(t *testing.T) {
			address := "is-" + state + "@example.com"
			id := w.person(ctx, t, identity.User{}, profileEmail(address, profileState(state)))
			found := holder(ctx, t, w.email(ctx, t, address))
			require.NotNil(t, found)
			assert.Equal(t, id, found.UserID)
			assert.Equal(t, state, found.State)
		})
	}

	t.Run("nobody", func(t *testing.T) {
		assert.Nil(t, holder(ctx, t, w.email(ctx, t, "nobody@example.com")))
		assert.Nil(t, holder(ctx, t, w.typed(ctx, t, identity.KindPhone, "+15550199")))
	})

	t.Run("taken back", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profilePhone("+15550110"))
		w.takenOff(ctx, t, w.gives(ctx, t, alice, profileEmail("alice@acme.example")), acme)
		assert.Nil(t, holder(ctx, t, w.email(ctx, t, "alice@acme.example")))
	})

	t.Run("on another name of a company's domain", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@acme.example"))
		found := holder(ctx, t, w.email(ctx, t, "Bob+news@acme.test"))
		require.NotNil(t, found)
		assert.Equal(t, bob, found.UserID)
	})

	t.Run("an account at a provider that names an address does not hold it", func(t *testing.T) {
		carol := w.person(ctx, t, identity.User{}, namesGoogle("1001", "carol@example.com"))
		assert.Nil(t, holder(ctx, t, w.email(ctx, t, "carol@example.com")))
		found := holder(ctx, t, namesAtGoogle("1001", "another@example.com"))
		require.NotNil(t, found, "it is held by its own name, whatever address it names")
		assert.Equal(t, carol, found.UserID)
	})

	t.Run("in another project", func(t *testing.T) {
		other := storetest.Project(t, w.db)
		other = identity.WithProject(other, profileProject(other))
		w.person(ctx, t, identity.User{}, profileEmail("dave@example.com"))
		assert.Nil(t, holder(other, t, w.email(other, t, "dave@example.com")))
	})

	t.Run("kept as a digest", func(t *testing.T) {
		ctx := namesDigested(ctx)
		w.keys.add()
		erin := w.person(ctx, t, identity.User{}, namesKeptAs(1, "erin@acme.example"))
		address := w.email(ctx, t, "erin@acme.example")
		found := holder(ctx, t, address)
		require.NotNil(t, found, "under the key from before")
		assert.Equal(t, erin, found.UserID)

		w.gives(ctx, t, erin, namesKeptAs(2, "erin@acme.example"))
		found = holder(ctx, t, address)
		require.NotNil(t, found)
		assert.EqualValues(t, 2, found.ValueKeyVersion, "the one under the newest key counts")

		w.keys.fails = errors.New("the keys cannot be opened")
		_, err := w.s.Holder(ctx, address)
		require.ErrorIs(t, err, w.keys.fails)
	})
}

func TestHeld(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) {
		ways.Allowed = []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayAuthenticator,
		}
	})
	acme := w.company(ctx, t, "Acme", "acme.example")
	refusedFor := func(t *testing.T, proofID, userID, identifierID string) *identity.Refusal {
		t.Helper()
		err := w.s.held(ctx, proofID, w.live(ctx, t, userID, identifierID))
		requireProfileRefusal(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.NotContains(t, err.Error(), userID)
		assert.NotContains(t, err.Error(), "@")
		if proofID == "" {
			assert.Nil(t, refused.Detail)
			return refused
		}
		details, is := refused.Detail.(*identitypb.IdentifierHeldDetails)
		require.True(t, is)
		assert.Equal(t, proofID, details.GetProofId())
		assert.NotContains(t, details.String(), userID)
		assert.NotContains(t, details.String(), "@")
		return refused
	}

	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	atHome := w.names(ctx, t, alice)["alice@example.com"].ID
	t.Run("without a proof", func(t *testing.T) {
		refused := refusedFor(t, "", alice, atHome)
		assert.Empty(t, refused.OfUserID)
		assert.Empty(t, refused.Missing)
	})
	t.Run("proved by what opens the other account", func(t *testing.T) {
		refused := refusedFor(t, "proof", alice, atHome)
		assert.Equal(t, alice, refused.OfUserID)
		assert.Empty(t, refused.Missing)
	})
	t.Run("the other account has an authenticator", func(t *testing.T) {
		w.giveAuthenticator(ctx, t, alice)
		refused := refusedFor(t, "proof", alice, atHome)
		assert.Equal(t, alice, refused.OfUserID)
		assert.Equal(t, identity.Missing{{{Way: identity.WayAuthenticator}}}, refused.Missing)
	})
	t.Run("the other account has a way of its own beside a work address", func(t *testing.T) {
		bob := w.person(ctx, t, identity.User{}, profileEmail("bob@acme.example"))
		phone := w.gives(ctx, t, bob, profilePhone("+15550101"))
		refused := refusedFor(t, "proof", bob, w.names(ctx, t, bob)["bob@acme.example"].ID)
		assert.Equal(t, bob, refused.OfUserID)
		assert.Equal(t, identity.Missing{{{Way: identity.WayPhoneCode, IdentifierID: phone}}}, refused.Missing)
	})
	t.Run("it only gets the other account back", func(t *testing.T) {
		carol := w.person(ctx, t, identity.User{}, profilePhone("+15550102"))
		recovery := w.gives(ctx, t, carol, profileEmail("carol@example.com", profileRecovery))
		refused := refusedFor(t, "proof", carol, recovery)
		assert.Equal(t, identity.Missing{{{
			Way: identity.WayPhoneCode, IdentifierID: w.names(ctx, t, carol)["+15550102"].ID,
		}}}, refused.Missing)
	})
	t.Run("one company's ways alone open the other account", func(t *testing.T) {
		dave := w.person(ctx, t, identity.User{}, profileEmail("dave@acme.example"))
		refused := refusedFor(t, "proof", dave, w.names(ctx, t, dave)["dave@acme.example"].ID)
		assert.Empty(t, refused.OfUserID)
		assert.Empty(t, refused.Missing)
	})
	t.Run("a company made the other account", func(t *testing.T) {
		erin := w.person(ctx, t, identity.User{ManagedByTenantID: acme}, profileEmail("erin@acme.example"))
		w.gives(ctx, t, erin, profilePhone("+15550103"))
		refused := refusedFor(t, "proof", erin, w.names(ctx, t, erin)["erin@acme.example"].ID)
		assert.Empty(t, refused.OfUserID)
		assert.Empty(t, refused.Missing)
	})
}

func TestAuthenticatorStep(t *testing.T) {
	t.Parallel()
	authenticator, codes := identity.Credential{Kind: door.HeldAuthenticator}, identity.Credential{Kind: door.HeldRecoveryCodes}
	all := []string{identity.WayEmailCode, identity.WayAuthenticator}
	for _, tc := range []struct {
		name    string
		has     []identity.Credential
		allowed []string
		want    identity.Missing
	}{
		{"none", []identity.Credential{{Kind: door.HeldPassword}, codes}, all, nil},
		{"an authenticator", []identity.Credential{authenticator}, all, identity.Missing{{{Way: identity.WayAuthenticator}}}},
		{"with recovery codes", []identity.Credential{authenticator, codes}, all, identity.Missing{{
			{Way: identity.WayAuthenticator}, {Way: identity.WayRecoveryCode},
		}}},
		{"in a project without them", []identity.Credential{authenticator, codes}, all[:1], nil},
	} {
		got := authenticatorStep(identity.Visitor{Credentials: tc.has, Project: identity.ProjectWays{Allowed: tc.allowed}})
		assert.Equal(t, tc.want, got, tc.name)
	}
}

func TestProvedBy(t *testing.T) {
	t.Parallel()
	for kind, way := range map[string]string{
		identity.KindEmail: identity.WayEmailCode, identity.KindPhone: identity.WayPhoneCode,
		identity.KindProvider: identity.WayProvider, identity.KindCompany: identity.WayCompany,
	} {
		row := identity.Identifier{ID: "row", ProjectID: "project", Kind: kind, Source: "google"}
		assert.Equal(t, []identity.SessionProof{{
			ProjectID: "project", IdentifierID: "row", Way: way, Source: "google", ProvedAtMs: profileStart,
		}}, provedBy(row, profileStart), kind)
	}
	assert.Empty(t, provedBy(identity.Identifier{ID: "row", Kind: identity.KindUsername}, profileStart))
}

func TestOnce(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")
	const lastDay = profileStart - 30*profileDay
	once := func(ctx context.Context, t *testing.T, n identity.Name) string {
		t.Helper()
		id, err := w.s.Once(ctx, n)
		require.NoError(t, err)
		return id
	}
	typed := func(t *testing.T, address string) identity.Name {
		t.Helper()
		n, err := w.s.Typed(ctx, identity.KindEmail, address)
		require.NoError(t, err)
		return n
	}

	for _, tc := range []struct {
		name  string
		who   identity.User
		by    string
		atMs  int64
		found bool
	}{
		{"yesterday", identity.User{}, acme, profileStart - profileDay, true},
		{"on the last day", identity.User{}, acme, lastDay + 1, true},
		{"too long ago", identity.User{}, acme, lastDay, false},
		{"taken off by its holder", identity.User{}, "", profileStart - profileDay, false},
		{"from an account that is closed", identity.User{Status: identity.StatusDeactivated}, acme, profileStart - profileDay, false},
		{"from an account that is switched off", identity.User{Status: identity.StatusSuspended}, acme, profileStart - profileDay, false},
		{
			"from an account that is part of another",
			identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: "another"},
			acme, profileStart - profileDay, false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := identity.NewID() + "@acme.example"
			id := w.person(ctx, t, tc.who)
			w.lost(ctx, t, id, tc.by, address, tc.atMs)
			if !tc.found {
				id = ""
			}
			assert.Equal(t, id, once(ctx, t, typed(t, address)))
		})
	}

	t.Run("nobody had it", func(t *testing.T) {
		assert.Empty(t, once(ctx, t, typed(t, "nobody@acme.example")))
	})

	t.Run("typed on another name of the domain", func(t *testing.T) {
		alice := w.person(ctx, t, identity.User{}, profileUsername("alice"))
		w.lost(ctx, t, alice, acme, "alice@acme.example", profileStart-profileDay)
		assert.Equal(t, alice, once(ctx, t, typed(t, "Alice@acme.test")))
	})

	t.Run("given to a joiner since", func(t *testing.T) {
		before := w.person(ctx, t, identity.User{}, profileUsername("bob"))
		w.lost(ctx, t, before, acme, "bob@acme.example", profileStart-profileDay)
		w.person(ctx, t, identity.User{}, profileEmail("bob@acme.example"))
		assert.Equal(t, before, once(ctx, t, typed(t, "bob@acme.example")), "the password may be theirs still")
	})

	t.Run("two had it", func(t *testing.T) {
		first, second := w.person(ctx, t, identity.User{}), w.person(ctx, t, identity.User{})
		w.lost(ctx, t, first, acme, "carol@acme.example", profileStart-3*profileDay)
		w.lost(ctx, t, second, acme, "carol@acme.example", profileStart-2*profileDay)
		assert.Equal(t, second, once(ctx, t, typed(t, "carol@acme.example")), "the last one counts")
	})

	t.Run("a phone is no company's to take back", func(t *testing.T) {
		assert.Empty(t, once(ctx, t, identity.Name{Kind: identity.KindPhone, Value: "+15550100"}))
	})

	t.Run("kept as a digest", func(t *testing.T) {
		ctx := w.keepsDigests(ctx, 2, "second", "first")
		dave := w.person(ctx, t, identity.User{}, profileUsername("dave"))
		id := w.gives(ctx, t, dave, heldKept("first", 1, "dave@acme.example"))
		_, err := w.s.d.Identifiers.End(ctx, []string{id}, takenByAddress, acme, profileStart-profileDay)
		require.NoError(t, err)
		assert.Equal(t, dave, once(ctx, t, typed(t, "dave@acme.example")), "under the key from before")
	})
}

func TestOf(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	added := func(days int64) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.AddedAtMs = profileStart - days*profileDay }
	}
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com", added(1)))
	w.gives(ctx, t, alice, profilePhone("+15550101", added(4)))
	w.gives(ctx, t, alice, profileEmail("typed@example.com", profileUnproved, added(5)))
	w.gives(ctx, t, alice, profileEmail("offered@example.com", profileState(identity.IdentifierOffered), added(3)))
	w.gives(ctx, t, alice, profileEmail("off@example.com", profileState(identity.IdentifierSuspended), added(2)))
	w.takenOff(ctx, t, w.gives(ctx, t, alice, profileEmail("gone@example.com")), "")
	w.person(ctx, t, identity.User{}, profileEmail("bob@example.com"))

	rows, err := w.s.Of(ctx, alice)
	require.NoError(t, err)
	values := make([]string, len(rows))
	for i, row := range rows {
		values[i] = row.Value
	}
	assert.Equal(t, []string{
		"alice@example.com", "typed@example.com", "+15550101", "offered@example.com", "off@example.com",
	}, values, "the main one, then the one added first")

	rows, err = w.s.Of(ctx, "nobody")
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestMine(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
	gone := w.gives(ctx, t, alice, profilePhone("+15550102"))
	w.takenOff(ctx, t, gone, "")
	bob := w.person(ctx, t, identity.User{}, profilePhone("+15550103"))
	call := w.as(ctx, alice)

	row, err := w.s.Mine(call, phone)
	require.NoError(t, err)
	require.NotNil(t, row)
	assert.Equal(t, "+15550101", row.Value)

	for name, asked := range map[string]struct {
		ctx context.Context
		id  string
	}{
		"another's":        {call, w.names(ctx, t, bob)["+15550103"].ID},
		"taken back":       {call, gone},
		"nobody's":         {call, "no such id"},
		"nobody signed in": {ctx, phone},
	} {
		row, err := w.s.Mine(asked.ctx, asked.id)
		require.NoError(t, err, name)
		assert.Nil(t, row, name)
	}
}

func TestNaming(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	acme := w.company(ctx, t, "Acme", "acme.example", "acme.test")
	naming := func(ctx context.Context, t *testing.T, address string) []string {
		t.Helper()
		rows, err := w.s.Naming(ctx, w.email(ctx, t, address))
		require.NoError(t, err)
		return heldValues(rows)
	}
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example"))
	w.person(ctx, t, identity.User{}, namesGoogle("1001", "alice@acme.example"))
	w.person(ctx, t, identity.User{}, profileEmail("bob@acme.example"), namesGoogle("1002", ""))
	w.takenOff(ctx, t, w.gives(ctx, t, alice, namesGoogle("1003", "alice@acme.example")), acme)

	assert.Equal(t, []string{"1001", "alice@acme.example"}, naming(ctx, t, "alice@acme.example"), "on two accounts")
	assert.Equal(t, []string{"1001", "alice@acme.example"}, naming(ctx, t, "alice@acme.test"), "typed on another name of the domain")
	assert.Empty(t, naming(ctx, t, "nobody@acme.example"))

	w.within(ctx, t, func(open context.Context) error {
		_, err := w.s.Naming(open, w.email(ctx, t, "alice@acme.example"))
		require.NoError(t, err)
		assert.False(t, w.waits(ctx, t, func(ctx context.Context) error {
			if _, err := w.s.Lock(ctx, alice); err != nil {
				return err
			}
			_, err := w.s.liveOf(ctx, alice, w.names(ctx, t, alice)["alice@acme.example"].ID)
			return err
		}), "it locks nothing")
		return nil
	})

	digested := namesDigested(ctx)
	w.keys.add()
	w.person(ctx, t, identity.User{}, namesKeptAs(1, "carol@acme.example"))
	w.person(ctx, t, identity.User{}, namesGoogle("1004", "carol@acme.example", func(row *identity.Identifier) {
		row.Address, row.ValueKeyVersion = namesDigest(2, "carol@acme.example"), 2
	}))
	found := naming(digested, t, "carol@acme.example")
	assert.ElementsMatch(t, []string{"1004", namesDigest(1, "carol@acme.example")}, found, "kept as a digest, under either key")

	w.keys.fails = errors.New("the keys cannot be opened")
	_, err := w.s.Naming(digested, identity.Name{Kind: identity.KindEmail, Value: "carol@acme.example", Domain: "acme.example"})
	require.ErrorIs(t, err, w.keys.fails)
}

func TestProved(t *testing.T) {
	t.Parallel()

	t.Run("an active one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		id := w.names(ctx, t, alice)["alice@example.com"].ID
		w.within(ctx, t, func(ctx context.Context) error { return w.s.Proved(ctx, id, profileStart) })
		row := w.live(ctx, t, alice, id)
		assert.Equal(t, profileStart, row.ProvedAtMs)
		assert.Equal(t, profileStart, row.LastUsedAtMs)
		assert.Empty(t, w.lines(ctx, t, auditLinked))
	})

	t.Run("a username is only used", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileUsername("alice"))
		id := w.names(ctx, t, alice)["alice"].ID
		w.within(ctx, t, func(ctx context.Context) error { return w.s.Proved(ctx, id, profileStart) })
		row := w.live(ctx, t, alice, id)
		assert.Zero(t, row.ProvedAtMs)
		assert.Equal(t, profileStart, row.LastUsedAtMs)
	})

	t.Run("one that was only typed", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		w.policy.AddressDomain = "accounts.example"
		alice := w.person(ctx, t, identity.User{}, profilePhone("+15550101"))
		id := w.gives(ctx, t, alice, profileEmail("alice@example.com", profileUnproved))
		require.Empty(t, w.account(ctx, t, alice).AccountAddress)
		for range 2 {
			w.within(ctx, t, func(ctx context.Context) error { return w.s.Proved(ctx, id, profileStart) })
		}
		row := w.live(ctx, t, alice, id)
		assert.Equal(t, identity.IdentifierActive, row.State)
		assert.Equal(t, profileStart, row.ProvedAtMs)
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		assert.Equal(t, "alice-at-example.com@accounts.example", w.account(ctx, t, alice).AccountAddress)
		lines := w.lines(ctx, t, auditLinked)
		require.Len(t, lines, 1, "proved twice, it was added once")
		assert.Equal(t, alice, lines[0].Target)
		assert.JSONEq(t, `{"kind":"email"}`, string(lines[0].Details))
	})

	t.Run("one that was only typed, twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com", profileUnproved))
		id := w.names(ctx, t, alice)["alice@example.com"].ID
		for _, err := range profileAtOnce(2, func(int) error {
			return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Proved(ctx, id, profileStart) })
		}) {
			require.NoError(t, err)
		}
		assert.Len(t, w.lines(ctx, t, auditLinked), 1)
	})

	t.Run("one the account has no more", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		id := w.gives(ctx, t, alice, profilePhone("+15550101"))
		w.takenOff(ctx, t, id, "")
		for _, gone := range []string{id, "no such id"} {
			err := w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Proved(ctx, gone, profileStart) })
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierUnknown)
		}
		assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, id))
	})

	t.Run("a phone", func(t *testing.T) {
		t.Parallel()
		w, ctx := newNamesWorld(t)
		ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.Times.PhoneQuietDays = 90 })
		used := func(daysAgo int64) func(*identity.Identifier) {
			return func(row *identity.Identifier) { row.LastUsedAtMs = profileStart - daysAgo*profileDay }
		}
		alice := w.person(ctx, t, identity.User{}, profilePhone("+15550101", used(89)))
		quiet := w.gives(ctx, t, alice, profilePhone("+15550102", used(91)))
		inUse := w.names(ctx, t, alice)["+15550101"].ID
		w.within(ctx, t, func(ctx context.Context) error {
			return errors.Join(w.s.Proved(ctx, inUse, profileStart), w.s.Proved(ctx, quiet, profileStart))
		})
		assert.Equal(t, profileStart, w.live(ctx, t, alice, inUse).LastUsedAtMs)
		row := w.live(ctx, t, alice, quiet)
		assert.Equal(t, profileStart, row.ProvedAtMs)
		assert.Equal(t, profileStart-91*profileDay, row.LastUsedAtMs, "a code alone does not say that it is theirs still")
	})
}

func TestPhoneUsed(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	ctx = namesWays(ctx, func(ways *identity.ProjectWays) { ways.Times.PhoneQuietDays = 90 })
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	address := w.names(ctx, t, alice)["alice@example.com"]
	phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
	gone := w.gives(ctx, t, alice, profilePhone("+15550102"))
	w.takenOff(ctx, t, gone, "")

	for _, id := range []string{phone, address.ID, gone, "no such id"} {
		require.NoError(t, w.s.PhoneUsed(ctx, id, profileStart))
	}
	row := w.live(ctx, t, alice, phone)
	assert.Equal(t, profileStart, row.LastUsedAtMs, "also one that had gone quiet")
	assert.Equal(t, profileStart, row.ProvedAtMs)
	assert.Equal(t, address, w.live(ctx, t, alice, address.ID), "it says nothing of an address")
	assert.Equal(t, identity.IdentifierTakenBack, w.stateOf(ctx, t, gone))
}

func TestRecovered(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	alice := w.person(ctx, t, identity.User{}, profilePhone("+15550101"))
	id := w.gives(ctx, t, alice, profileEmail("alice@example.com", profileRecovery))
	recovered := func(ctx context.Context) int64 {
		untilMs, err := w.s.Recovered(ctx, id)
		require.NoError(t, err)
		return untilMs
	}

	without := namesWays(ctx, func(ways *identity.ProjectWays) { ways.Times.RecoveryHoldDays = 0 })
	assert.Zero(t, recovered(without), "a project that holds nobody")
	assert.Zero(t, w.live(ctx, t, alice, id).HoldStartedAtMs)

	first := profileStart + 7*profileDay
	assert.Equal(t, first, recovered(ctx))
	w.passes(6 * profileDay)
	assert.Equal(t, first, recovered(ctx), "again while it runs")
	w.passes(profileDay)
	assert.Equal(t, first+7*profileDay, recovered(ctx), "it is over, so it begins anew")

	w.takenOff(ctx, t, id, "")
	_, err := w.s.Recovered(ctx, id)
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierUnknown)
}

func TestHoldUntil(t *testing.T) {
	t.Parallel()
	w, ctx := newNamesWorld(t)
	alice := w.person(ctx, t, identity.User{}, profilePhone("+15550101"))
	first := w.gives(ctx, t, alice, profileEmail("alice@example.com", profileRecovery))
	second := w.gives(ctx, t, alice, profileEmail("alice@gmail.com", profileRecovery))
	holdUntil := func(userID string) int64 {
		untilMs, err := w.s.HoldUntil(ctx, userID)
		require.NoError(t, err)
		return untilMs
	}
	recovered := func(id string) {
		_, err := w.s.Recovered(ctx, id)
		require.NoError(t, err)
	}

	assert.Zero(t, holdUntil(alice), "none")
	assert.Zero(t, holdUntil("nobody"))
	recovered(first)
	assert.Equal(t, profileStart+7*profileDay, holdUntil(alice))
	w.passes(2 * profileDay)
	recovered(second)
	assert.Equal(t, profileStart+9*profileDay, holdUntil(alice), "the later one counts")
	w.passes(6 * profileDay)
	assert.Equal(t, profileStart+9*profileDay, holdUntil(alice), "the first is over and the second runs")
	w.passes(profileDay)
	assert.Zero(t, holdUntil(alice), "both are over")
}

func TestHoldEnd(t *testing.T) {
	t.Parallel()
	const week, now = 7 * profileDay, profileStart
	started := func(times ...int64) []identity.Identifier {
		rows := make([]identity.Identifier, len(times))
		for i, at := range times {
			rows[i].HoldStartedAtMs = at
		}
		return rows
	}
	for _, tc := range []struct {
		name   string
		of     []identity.Identifier
		holdMs int64
		want   int64
	}{
		{"no names", nil, week, 0},
		{"none", started(0, 0), week, 0},
		{"one", started(0, now-profileDay), week, now + 6*profileDay},
		{"two", started(now-profileDay, now-3*profileDay), week, now + 6*profileDay},
		{"over just now", started(now - week), week, 0},
		{"over in a moment", started(now - week + 1), week, now + 1},
		{"a project that holds nobody", started(now), 0, 0},
	} {
		assert.Equal(t, tc.want, holdEnd(tc.of, tc.holdMs, now), tc.name)
	}
}

func TestLetGoUnproved(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	mallory := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com", profileUnproved))
	phone := w.gives(ctx, t, mallory, profilePhone("+15550101"))
	typed := w.names(ctx, t, mallory)["alice@example.com"]
	w.password(ctx, t, mallory)
	w.passkey(ctx, t, mallory, "a passkey")
	byAddress := w.session(ctx, t, mallory, heldCode(typed.ID))
	byBoth := w.session(ctx, t, mallory, heldCode(typed.ID), heldCode(phone))
	byPasskey := w.session(ctx, t, mallory, heldKey("a passkey"))
	link := w.link(ctx, t, mallory, "alice@example.com")
	letGo := func(row identity.Identifier) error {
		return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.letGoUnproved(ctx, row) })
	}

	require.Error(t, w.s.letGoUnproved(ctx, typed), "it locks the account, so it needs a transaction")
	require.NoError(t, letGo(typed))
	assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, AtMs: profileStart}, w.row(ctx, t, typed.ID))
	assert.True(t, w.row(ctx, t, phone).IsMain, "the account gets its next main name")
	assert.Equal(t, "a hash", w.account(ctx, t, mallory).PasswordHash, "it keeps its password")
	assert.Equal(t, []string{"a passkey"}, w.passkeys(ctx, t, mallory))
	assert.Equal(t, whyWaysChanged, w.endedFor(ctx, t, byAddress), "nothing else opened this session")
	assert.Empty(t, w.endedFor(ctx, t, byBoth))
	assert.Empty(t, w.endedFor(ctx, t, byPasskey))
	assert.Equal(t, []string{typed.ID}, w.ended.read(&w.ended.appPasswords))
	assert.False(t, w.linkWorks(ctx, t, link), "whoever reads that mailbox sets no password here")

	once, err := w.s.Once(ctx, heldName("alice@example.com"))
	require.NoError(t, err)
	assert.Empty(t, once, "no password finds the account by it")
	assert.Empty(t, w.teller.of(tellWayRemoved, mallory), "the address was never theirs, so nobody is mailed")

	require.NoError(t, letGo(typed), "again")
	lines := w.lines(ctx, t, auditVoided)
	require.Len(t, lines, 1)
	assert.Equal(t, mallory, lines[0].Target)
	assert.JSONEq(t, `{"kind":"email"}`, string(lines[0].Details), "without the address")

	requireProfileRefusal(t, letGo(w.names(ctx, t, mallory)["+15550101"]), connect.CodeAlreadyExists, refusal.IdentifierHeld)
	assert.Equal(t, identity.IdentifierActive, w.row(ctx, t, phone).State)
}
