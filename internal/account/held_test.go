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

func TestVisitor(t *testing.T) {
	t.Parallel()

	t.Run("what opens an account, and whose it is", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice", ManagedByTenantID: acme, SetUpAtMs: profileStart - profileYear})
		atAcme := w.gives(ctx, t, alice, profileEmail("alice@acme.example"))
		own := w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
		w.gives(ctx, t, alice, profileEmail("alice@club.example"))
		w.password(ctx, t, alice)
		w.passkey(ctx, t, alice, "a phone's")
		w.counts(ctx, t, alice, acme, heldWay{door.HeldPasskey, "a phone's"}, heldWay{door.HeldIdentifier, phone})
		number := w.attach(ctx, t, acme, alice, "phone", "+15550102")
		address := w.attach(ctx, t, acme, alice, "email", "alice@beta.example")

		v, err := w.s.visitor(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, alice, v.UserID)
		assert.Equal(t, "Alice", v.Account.Name)
		assert.Equal(t, identity.ProjectOf(ctx).Ways, v.Project)
		assert.Equal(t, profileStart, v.NowMs)

		assert.Equal(t, heldValues(slices.Collect(maps.Values(w.names(ctx, t, alice)))), heldValues(v.Identifiers))
		assert.Equal(t, map[string]string{atAcme: acme, address: beta}, v.ControlledBy)
		assert.Equal(t, map[string]int64{atAcme: profileStart - 2*profileYear}, v.ControlledSince)
		assert.Equal(t, map[string]bool{own: true}, v.PublicMail)

		assert.ElementsMatch(t, []identity.Credential{
			{Kind: door.HeldPassword}, {Kind: door.HeldPasskey, ID: "a phone's"},
		}, v.Credentials)
		var marked []heldWay
		for _, mark := range v.UnderTenant {
			assert.Equal(t, acme, mark.TenantID)
			marked = append(marked, heldWay{mark.Kind, mark.CredentialID})
		}
		assert.ElementsMatch(t, []heldWay{{door.HeldPasskey, "a phone's"}, {door.HeldIdentifier, phone}}, marked)
		var attached []string
		for _, login := range v.Attached {
			attached = append(attached, login.ID)
		}
		assert.ElementsMatch(t, []string{number, address}, attached)
	})

	t.Run("an account with nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		v, err := w.s.visitor(ctx, alice)
		require.NoError(t, err)
		assert.Empty(t, v.Identifiers)
		assert.Empty(t, v.Credentials)
		assert.Empty(t, v.PublicMail)
	})

	t.Run("no such account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		_, err := w.s.visitor(ctx, "nobody")
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.AccountUnknown)
	})
}

func TestMark(t *testing.T) {
	t.Parallel()

	for _, way := range []heldWay{
		{door.HeldPassword, ""},
		{door.HeldPasskey, "a phone's"},
		{door.HeldAuthenticator, ""},
		{door.HeldRecoveryCodes, ""},
		{door.HeldIdentifier, "an address"},
	} {
		t.Run(way.kind, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
			alice, bob := w.person(ctx, t, identity.User{Name: "Alice"}), w.person(ctx, t, identity.User{Name: "Bob"})
			w.counts(ctx, t, bob, acme, way)

			require.NoError(t, w.s.mark(ctx, alice, way.kind, way.id, ""), "it counted as nobody's before")
			assert.Empty(t, w.counted(ctx, t, alice))

			require.NoError(t, w.s.mark(ctx, alice, way.kind, way.id, acme))
			marks, err := w.s.d.Marks.Of(ctx, alice)
			require.NoError(t, err)
			assert.Equal(t, []identity.CredentialUnderTenant{{
				ProjectID: identity.ProjectOf(ctx).ID, UserID: alice, Kind: way.kind, CredentialID: way.id, TenantID: acme,
				AddedAtMs: profileStart,
			}}, marks)

			require.NoError(t, w.s.mark(ctx, alice, way.kind, way.id, beta))
			assert.Equal(t, map[heldWay]string{way: beta}, w.counted(ctx, t, alice), "it counts as one company's")

			require.NoError(t, w.s.mark(ctx, alice, way.kind, way.id, ""))
			assert.Empty(t, w.counted(ctx, t, alice))
			assert.Equal(t, map[heldWay]string{way: acme}, w.counted(ctx, t, bob), "somebody else's stays")
		})
	}

	t.Run("a kind there is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, alice := w.company(ctx, t, "Acme"), w.person(ctx, t, identity.User{Name: "Alice"})
		requireProfileFault(t, w.s.mark(ctx, alice, "a fingerprint", "", acme))
	})
}

// heldAsk is an account that a case of a table prepares.
type heldAsk struct {
	t     *testing.T
	ctx   context.Context
	w     *heldWorld
	acme  string
	alice string
}

func newHeldAsk(t *testing.T) heldAsk {
	t.Helper()
	w, ctx := newHeldWorld(t)
	return heldAsk{
		t: t, ctx: ctx, w: w, acme: w.company(ctx, t, "Acme", "acme.example"),
		alice: w.person(ctx, t, identity.User{Name: "Alice"}),
	}
}

func (a heldAsk) password()                      { a.w.password(a.ctx, a.t, a.alice) }
func (a heldAsk) passkey(credentialID string)    { a.w.passkey(a.ctx, a.t, a.alice, credentialID) }
func (a heldAsk) gives(name identity.Identifier) { a.w.gives(a.ctx, a.t, a.alice, name) }
func (a heldAsk) codes()                         { a.w.giveCodes(a.ctx, a.t, a.alice) }
func (a heldAsk) lost(address string, agoMs int64) {
	a.w.lost(a.ctx, a.t, a.alice, a.acme, address, profileStart-agoMs)
}

func TestAnswers(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name string
		has  func(a heldAsk)
		want []string
	}{
		{"nothing", func(heldAsk) {}, nil},
		{"a name is no answer", func(a heldAsk) { a.gives(profileUsername("alice")) }, nil},
		{"a password", heldAsk.password, []string{identity.WayPassword}},
		{"a passkey", func(a heldAsk) { a.passkey("one") }, []string{identity.WayPasskey}},
		{"two passkeys are one way", func(a heldAsk) { a.passkey("one"); a.passkey("two") }, []string{identity.WayPasskey}},
		{"an authenticator", func(a heldAsk) { a.w.giveAuthenticator(a.ctx, a.t, a.alice) }, []string{identity.WayAuthenticator}},
		{"an authenticator nobody finished", func(a heldAsk) { a.w.begun(a.ctx, a.t, a.alice) }, nil},
		{"recovery codes", heldAsk.codes, []string{identity.WayRecoveryCode}},
		{"recovery codes that are all used", func(a heldAsk) {
			a.codes()
			for _, code := range []string{profileSecret + " code 1", profileSecret + " code 2"} {
				spent, err := a.w.s.d.RecoveryCodes.Spend(a.ctx, a.alice, code, profileStart)
				require.NoError(a.t, err)
				require.True(a.t, spent)
			}
		}, nil},
		{"everything, always in one order", func(a heldAsk) {
			a.codes()
			a.w.giveAuthenticator(a.ctx, a.t, a.alice)
			a.passkey("one")
			a.password()
		}, []string{identity.WayPassword, identity.WayPasskey, identity.WayAuthenticator, identity.WayRecoveryCode}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := newHeldAsk(t)
			c.has(a)
			answers, err := a.w.s.Answers(a.ctx, a.alice)
			require.NoError(t, err)
			assert.Equal(t, c.want, answers)
		})
	}

	t.Run("an account there is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		answers, err := w.s.Answers(ctx, "nobody")
		require.NoError(t, err)
		assert.Empty(t, answers)
	})
}

func TestHasWayIn(t *testing.T) {
	t.Parallel()
	const kept = 30 * profileDay // How long a password finds an account by an address that was taken back.

	for _, c := range []struct {
		name string
		has  func(a heldAsk)
		want bool
	}{
		{"nothing", func(heldAsk) {}, false},
		{"a number of their own", func(a heldAsk) { a.gives(profilePhone("+15550101")) }, true},
		{"only a passkey", func(a heldAsk) { a.passkey("one") }, true},
		{"a password and a username", func(a heldAsk) { a.password(); a.gives(profileUsername("alice")) }, true},
		{"a password and no name", heldAsk.password, false},
		{"a password whose address went yesterday", func(a heldAsk) {
			a.password()
			a.lost("alice@acme.example", profileDay)
		}, true},
		{"a password in the last moment of its time", func(a heldAsk) {
			a.password()
			a.lost("alice@acme.example", kept-1)
		}, true},
		{"a password whose time is over", func(a heldAsk) {
			a.password()
			a.lost("alice@acme.example", kept)
		}, false},
		{"an address that went yesterday and no password", func(a heldAsk) { a.lost("alice@acme.example", profileDay) }, false},
		{"a password whose address somebody else lost later", func(a heldAsk) {
			a.password()
			a.lost("alice@acme.example", 3*profileDay)
			bob := a.w.person(a.ctx, a.t, identity.User{Name: "Bob"})
			a.w.lost(a.ctx, a.t, bob, a.acme, "alice@acme.example", profileStart-profileDay)
		}, false},
		{"a password that finds it by another address it lost", func(a heldAsk) {
			a.password()
			a.lost("alice@acme.example", 3*profileDay)
			a.lost("a.smith@acme.example", 4*profileDay)
			bob := a.w.person(a.ctx, a.t, identity.User{Name: "Bob"})
			a.w.lost(a.ctx, a.t, bob, a.acme, "alice@acme.example", profileStart-profileDay)
		}, true},
		{"a password whose address its holder took off", func(a heldAsk) {
			a.password()
			a.w.lost(a.ctx, a.t, a.alice, "", "alice@example.com", profileStart-profileDay)
		}, false},
		{"only what is switched off", func(a heldAsk) {
			a.gives(profileEmail("alice@acme.example", profileState(identity.IdentifierSuspended)))
		}, false},
		{"only what is offered", func(a heldAsk) {
			a.gives(profileEmail("alice@acme.example", profileState(identity.IdentifierOffered)))
		}, false},
		{"only what is attached", func(a heldAsk) { a.w.attach(a.ctx, a.t, a.acme, a.alice, "phone", "+15550101") }, false},
		{"only second steps", func(a heldAsk) { a.codes(); a.w.giveAuthenticator(a.ctx, a.t, a.alice) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a := newHeldAsk(t)
			c.has(a)
			has, err := a.w.s.HasWayIn(a.ctx, a.alice)
			require.NoError(t, err)
			assert.Equal(t, c.want, has)
		})
	}

	t.Run("an account there is not", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		has, err := w.s.HasWayIn(ctx, "nobody")
		require.NoError(t, err)
		assert.False(t, has)
	})
}

func TestOpens(t *testing.T) {
	t.Parallel()
	provider := identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "a subject"}
	company := identity.Identifier{Kind: identity.KindCompany, Source: "a connection", Value: "a subject"}
	password, passkey := []string{identity.WayPassword}, []string{identity.WayPasskey}
	second := []string{identity.WayAuthenticator, identity.WayRecoveryCode}

	for _, c := range []struct {
		name    string
		rows    []identity.Identifier
		answers []string
		byLost  bool
		want    bool
	}{
		{"nothing", nil, nil, false, false},
		{"an address", []identity.Identifier{profileEmail("alice@example.com")}, nil, false, true},
		{"an address nobody proved", []identity.Identifier{profileEmail("alice@example.com", profileUnproved)}, nil, false, true},
		{"a number", []identity.Identifier{profilePhone("+15550101")}, nil, false, true},
		{"an account at a provider", []identity.Identifier{profileName(provider)}, nil, false, true},
		{"an account at a company", []identity.Identifier{profileName(company)}, nil, false, true},
		{"a passkey", nil, passkey, false, true},
		{"a username", []identity.Identifier{profileUsername("alice")}, nil, false, false},
		{"a username and a password", []identity.Identifier{profileUsername("alice")}, password, false, true},
		{
			"a username that is switched off and a password",
			[]identity.Identifier{profileUsername("alice", profileState(identity.IdentifierSuspended))},
			password, false, false,
		},
		{"a password and no name", nil, password, false, false},
		{"a password and an address that was taken back", nil, password, true, true},
		{"an address that was taken back and no password", nil, second, true, false},
		{"an address for recovery", []identity.Identifier{profileEmail("alice@example.com", profileRecovery)}, nil, false, false},
		{
			"an address for recovery and a password",
			[]identity.Identifier{profileEmail("alice@example.com", profileRecovery)},
			password, false, false,
		},
		{"only second steps", nil, second, false, false},
		{"a username and second steps", []identity.Identifier{profileUsername("alice")}, second, false, false},
		{
			"an address that is offered",
			[]identity.Identifier{profileEmail("alice@acme.example", profileState(identity.IdentifierOffered))},
			password, false, false,
		},
		{
			"an address that is switched off",
			[]identity.Identifier{profileEmail("alice@acme.example", profileState(identity.IdentifierSuspended))},
			password, false, false,
		},
		{"one that is switched off beside one that is on", []identity.Identifier{
			profileEmail("alice@acme.example", profileState(identity.IdentifierSuspended)), profilePhone("+15550101"),
		}, nil, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, opens(c.rows, c.answers, c.byLost))
		})
	}
}

func TestLastWay(t *testing.T) {
	t.Parallel()
	named := func(id string, name identity.Identifier) identity.Identifier {
		name.ID = id
		return name
	}
	home := named("home", profileEmail("alice@example.com"))
	work := named("work", profileEmail("alice@acme.example"))
	mobile := named("mobile", profilePhone("+15550101"))
	called := named("called", profileUsername("alice"))
	spare := named("spare", profileEmail("spare@example.com", profileRecovery))
	off := named("off", profileEmail("alice@acme.example", profileState(identity.IdentifierSuspended)))
	password, passkey := identity.WayPassword, identity.WayPasskey

	for _, c := range []struct {
		name          string
		rows          []identity.Identifier
		answers       []string
		leavingID     string
		leavingAnswer string
		refused       bool
	}{
		{"one of two addresses", []identity.Identifier{home, work}, nil, "home", "", false},
		{"the only address", []identity.Identifier{home}, nil, "home", "", true},
		{"the address beside one that is switched off", []identity.Identifier{home, off}, nil, "home", "", true},
		{"one's own address, where a company's is left", []identity.Identifier{work, home}, nil, "home", "", false},
		{"the number beside a passkey", []identity.Identifier{mobile}, []string{passkey}, "mobile", "", false},
		{"the passkey beside a number", []identity.Identifier{mobile}, []string{passkey}, "", passkey, false},
		{"the only passkey", nil, []string{passkey}, "", passkey, true},
		{"the passkey beside a username with a password", []identity.Identifier{called}, []string{password, passkey}, "", passkey, false},
		{"the passkey beside a username without one", []identity.Identifier{called}, []string{passkey}, "", passkey, true},
		{"the password of a username", []identity.Identifier{called}, []string{password}, "", password, true},
		{"the username of a password", []identity.Identifier{called}, []string{password}, "called", "", true},
		{"the address beside a password", []identity.Identifier{home}, []string{password}, "home", "", true},
		{"the address beside second steps", []identity.Identifier{home}, []string{identity.WayAuthenticator, identity.WayRecoveryCode}, "home", "", true},
		{"a second step", []identity.Identifier{home}, []string{identity.WayAuthenticator}, "", identity.WayAuthenticator, false},
		{"an address for recovery", []identity.Identifier{home, spare}, nil, "spare", "", false},
		{"the address beside one for recovery", []identity.Identifier{home, spare}, nil, "home", "", true},
		{"what opened nothing before", []identity.Identifier{called}, nil, "called", "", false},
		{"nothing", []identity.Identifier{home}, nil, "", "", false},
		{"what the account does not have", []identity.Identifier{home}, nil, "somebody else's", passkey, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rows, answers := slices.Clone(c.rows), slices.Clone(c.answers)
			err := lastWay(rows, answers, c.leavingID, c.leavingAnswer)
			if c.refused {
				requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, c.rows, rows, "what it was given stays as it is")
			assert.Equal(t, c.answers, answers)
		})
	}
}
