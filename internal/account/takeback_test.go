package account

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// heldName is the name of an address as somebody types it.
func heldName(address string) identity.Name { return profileEmail(address).Name() }

// heldAt is an account at a provider or a connection that last named an address.
func heldAt(kind, source, address string) identity.Identifier {
	name := profileEmail(address)
	name.Kind, name.Source, name.Value = kind, source, "the subject of "+address
	return name
}

// heldKept is an address the project keeps only as the digest one of its keys makes, with that key's number.
func heldKept(key string, version int32, address string) identity.Identifier {
	return profileEmail(address, func(name *identity.Identifier) {
		name.Value, name.Address, name.ValueKeyVersion = heldDigest(key, address), "", version
	})
}

// heldProvedAt says when a name was proved.
func heldProvedAt(atMs int64) func(*identity.Identifier) {
	return func(name *identity.Identifier) { name.ProvedAtMs = atMs }
}

// takes takes an address back in a transaction of its own.
func (w *heldWorld) takes(ctx context.Context, address identity.Name, tenantID string) ([]identity.Identifier, error) {
	var ended []identity.Identifier
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		var err error
		ended, err = w.s.TakeBack(ctx, address, tenantID, takenByAddress)
		return err
	})
	return ended, err
}

// issues has the project issue an account its address, and returns it.
func (w *heldWorld) issues(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	w.policy.AddressDomain = "accounts.example"
	_, err := heldIn(ctx, w, userID, func(ctx context.Context) (any, error) { return nil, w.s.issueNow(ctx, userID, false) })
	require.NoError(t, err)
	return w.account(ctx, t, userID).AccountAddress
}

func TestTakeBack(t *testing.T) {
	t.Parallel()

	t.Run("from its holder", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example"))
		address := w.names(ctx, t, alice)["alice@acme.example"]

		ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		require.Len(t, ended, 1)
		assert.Equal(t, address.ID, ended[0].ID)
		assert.Equal(t, alice, ended[0].UserID, "its caller has to know whose it was")
		assert.Equal(t, heldRow{
			State: identity.IdentifierTakenBack, Reason: takenByAddress, TenantID: acme, AtMs: profileStart,
		}, w.row(ctx, t, address.ID))

		left := w.names(ctx, t, alice)
		require.Len(t, left, 1)
		assert.True(t, left["alice@example.com"].IsMain, "the account is called by what it has left")
		assert.Len(t, w.names(ctx, t, bob), 1)
		w.gives(ctx, t, bob, profileEmail("alice@acme.example")) // It checks that the name is free.
	})

	for _, state := range []string{identity.IdentifierUnproved, identity.IdentifierOffered, identity.IdentifierSuspended} {
		t.Run("one that is "+state, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			acme := w.company(ctx, t, "Acme", "acme.example")
			alice := w.person(ctx, t, identity.User{Name: "Alice"})
			id := w.gives(ctx, t, alice, profileEmail("alice@acme.example", profileState(state)))
			ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
			require.NoError(t, err)
			assert.Len(t, ended, 1)
			assert.Equal(t, identity.IdentifierTakenBack, w.row(ctx, t, id).State)
		})
	}

	t.Run("every sign-in that names it, on two accounts", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"},
			profileEmail("alice@acme.example"), heldAt(identity.KindCompany, "a connection", "alice@acme.example"),
			heldAt(identity.KindProvider, "google", "alice@example.com"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"},
			profilePhone("+15550102"), heldAt(identity.KindProvider, "google", "alice@acme.example"))

		ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice@acme.example", "the subject of alice@acme.example", "the subject of alice@acme.example"},
			heldValues(ended))
		var whose []string
		for _, row := range ended {
			whose = append(whose, row.UserID)
		}
		assert.ElementsMatch(t, []string{alice, alice, bob}, whose)
		left := w.names(ctx, t, alice)
		assert.Len(t, left, 1)
		assert.Contains(t, left, "the subject of alice@example.com")
		left = w.names(ctx, t, bob)
		assert.Len(t, left, 1)
		assert.Contains(t, left, "+15550102")
	})

	t.Run("a username that is the address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileUsername("alice@acme.example"), profileUsername("alice"))
		ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Equal(t, []string{"alice@acme.example"}, heldValues(ended))
		assert.Contains(t, w.names(ctx, t, alice), "alice")
	})

	t.Run("nobody has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		ended, err := w.takes(ctx, heldName("bob@acme.example"), acme)
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Len(t, w.names(ctx, t, alice), 1)
	})

	t.Run("a digest under each key", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		ctx = w.keepsDigests(ctx, 2, "second-key", "first-key")
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, heldKept("first-key", 1, "alice@acme.example"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, heldKept("second-key", 2, "alice@acme.example"))
		carol := w.person(ctx, t, identity.User{Name: "Carol"}, heldKept("second-key", 2, "carol@acme.example"))

		ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Equal(t,
			[]string{heldDigest("first-key", "alice@acme.example"), heldDigest("second-key", "alice@acme.example")}, heldValues(ended))
		assert.Empty(t, w.names(ctx, t, alice))
		assert.Empty(t, w.names(ctx, t, bob))
		assert.Len(t, w.names(ctx, t, carol), 1)
	})

	t.Run("by the digest itself, under either key", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		ctx = w.keepsDigests(ctx, 2, "second-key", "first-key")
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"},
			heldKept("first-key", 1, "alice@acme.example"), heldKept("second-key", 2, "a.smith@acme.example"))
		for _, row := range w.names(ctx, t, alice) {
			ended, err := w.takes(ctx, row.Name(), acme)
			require.NoError(t, err)
			assert.Equal(t, []string{row.Value}, heldValues(ended))
		}
		assert.Empty(t, w.names(ctx, t, alice), "whoever is removed loses the address, whichever key it is under")
	})

	t.Run("the address the project issued is made anew", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@mail.example"))
		require.Equal(t, "alice-at-acme.example@accounts.example", w.issues(ctx, t, alice))
		_, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Equal(t, "alice-at-mail.example@accounts.example", w.account(ctx, t, alice).AccountAddress)
	})

	t.Run("again takes nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		id := w.gives(ctx, t, alice, profileEmail("alice@acme.example"))
		_, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		before := w.row(ctx, t, id)
		w.passes(profileDay)
		ended, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Equal(t, before, w.row(ctx, t, id), "the days a password still finds the account do not begin again")
	})

	t.Run("two at once take it once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		ended := make([][]identity.Identifier, 2)
		errs := profileAtOnce(2, func(n int) (err error) {
			ended[n], err = w.takes(ctx, heldName("alice@acme.example"), acme)
			return err
		})
		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.Equal(t, []string{"alice@acme.example"}, heldValues(slices.Concat(ended...)))
		assert.Empty(t, w.names(ctx, t, alice))
	})
}

func TestEndIdentifiers(t *testing.T) {
	t.Parallel()

	ends := func(ctx context.Context, w *heldWorld, userID, tenantID string, rows ...identity.Identifier) ([]identity.Identifier, error) {
		return heldIn(ctx, w, userID, func(ctx context.Context) ([]identity.Identifier, error) {
			return w.s.end(ctx, userID, rows, takenByAddress, tenantID)
		})
	}

	t.Run("what hung on it inside the account goes with it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
		names := w.names(ctx, t, alice)
		gone, stays := names["alice@acme.example"], names["alice@example.com"]
		w.passkey(ctx, t, alice, "a phone's")
		w.counts(ctx, t, alice, acme, heldWay{door.HeldIdentifier, gone.ID}, heldWay{door.HeldPasskey, "a phone's"})
		dead, works := w.link(ctx, t, alice, "alice@acme.example"), w.link(ctx, t, alice, "alice@example.com")

		ended, err := ends(ctx, w, alice, acme, gone)
		require.NoError(t, err)
		require.Len(t, ended, 1)
		assert.Equal(t, identity.IdentifierTakenBack, ended[0].State, "the row is as it was ended")
		assert.Equal(t, acme, ended[0].TakenBackByTenantID)
		assert.True(t, w.row(ctx, t, stays.ID).IsMain)
		assert.Equal(t, map[heldWay]string{{door.HeldPasskey, "a phone's"}: acme}, w.counted(ctx, t, alice))
		assert.False(t, w.linkWorks(ctx, t, dead))
		assert.True(t, w.linkWorks(ctx, t, works))

		w.passes(profileDay)
		ended, err = ends(ctx, w, alice, "", gone)
		require.NoError(t, err)
		assert.Empty(t, ended, "it is ended once")
		assert.Equal(t, heldRow{
			State: identity.IdentifierTakenBack, Reason: takenByAddress, TenantID: acme, AtMs: profileStart,
		}, w.row(ctx, t, gone.ID))
	})

	t.Run("a number ends no link", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"), profilePhone("+15550101"))
		works := w.link(ctx, t, alice, "alice@example.com")
		ended, err := ends(ctx, w, alice, "", w.names(ctx, t, alice)["+15550101"])
		require.NoError(t, err)
		assert.Len(t, ended, 1)
		assert.True(t, w.linkWorks(ctx, t, works))
	})

	t.Run("the last one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		ended, err := ends(ctx, w, alice, "", w.names(ctx, t, alice)["alice@example.com"])
		require.NoError(t, err)
		assert.Len(t, ended, 1)
		assert.Empty(t, w.account(ctx, t, alice).Email)
	})

	t.Run("the address the project issued", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@mail.example"), profileEmail("a.smith@mail.example"))
		first := w.issues(ctx, t, alice)
		names := w.names(ctx, t, alice)
		_, err := ends(ctx, w, alice, "", names["a.smith@mail.example"])
		require.NoError(t, err)
		assert.Equal(t, first, w.account(ctx, t, alice).AccountAddress, "it was not made of this one")
		w.gives(ctx, t, alice, profileEmail("alice.smith@mail.example"))
		_, err = ends(ctx, w, alice, "", names["alice@mail.example"])
		require.NoError(t, err)
		assert.Equal(t, "alice.smith-at-mail.example@accounts.example", w.account(ctx, t, alice).AccountAddress)
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		works := w.link(ctx, t, alice, "alice@example.com")
		ended, err := ends(ctx, w, alice, "")
		require.NoError(t, err)
		assert.Empty(t, ended)
		assert.Len(t, w.names(ctx, t, alice), 1)
		assert.True(t, w.linkWorks(ctx, t, works))
	})
}

func TestMadeIssued(t *testing.T) {
	t.Parallel()
	main := func(name identity.Identifier) identity.Identifier {
		name.IsMain = true
		return name
	}
	address, username := profileEmail("alice@example.com"), profileUsername("alice")
	for _, c := range []struct {
		name       string
		gone, left []identity.Identifier
		want       bool
	}{
		{"the username", []identity.Identifier{username}, []identity.Identifier{main(address)}, true},
		{"the main address", []identity.Identifier{main(address)}, nil, true},
		{"the main address beside a username", []identity.Identifier{main(address)}, []identity.Identifier{username}, false},
		{"another address", []identity.Identifier{address}, []identity.Identifier{main(address)}, false},
		{"a number that was the main one", []identity.Identifier{main(profilePhone("+15550101"))}, nil, false},
		{"both", []identity.Identifier{main(address), username}, nil, true},
		{"nothing", nil, []identity.Identifier{main(address)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, madeIssued(c.gone, c.left))
		})
	}
}

func TestDropUnder(t *testing.T) {
	t.Parallel()

	drops := func(ctx context.Context, w *heldWorld, userID, tenantID string) (int, error) {
		return heldIn(ctx, w, userID, func(ctx context.Context) (int, error) { return w.s.DropUnder(ctx, userID, tenantID) })
	}

	t.Run("all the company could have planted, and nothing else", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"), profilePhone("+15550101"))
		address := w.gives(ctx, t, alice, profileEmail("planted@mail.example"))
		number := w.gives(ctx, t, alice, profilePhone("+15550102"))
		for _, credentialID := range []string{"own", "planted", "beta's"} {
			w.passkey(ctx, t, alice, credentialID)
		}
		w.password(ctx, t, alice)
		w.authenticator(ctx, t, alice)
		w.giveCodes(ctx, t, alice)
		w.counts(ctx, t, alice, acme,
			heldWay{door.HeldPassword, ""}, heldWay{door.HeldPasskey, "planted"}, heldWay{door.HeldAuthenticator, ""},
			heldWay{door.HeldRecoveryCodes, ""}, heldWay{door.HeldIdentifier, address}, heldWay{door.HeldIdentifier, number})
		w.counts(ctx, t, alice, beta, heldWay{door.HeldPasskey, "beta's"})
		own := w.names(ctx, t, alice)["+15550101"].ID
		byPasskey, byAddress := w.session(ctx, t, alice, heldKey("planted")), w.session(ctx, t, alice, heldCode(address))
		byBoth, byOwn := w.session(ctx, t, alice, heldKey("planted"), heldCode(own)), w.session(ctx, t, alice, heldCode(own))

		ways, err := drops(ctx, w, alice, acme)
		require.NoError(t, err)
		assert.Equal(t, 6, ways)
		assert.Equal(t, []string{"beta's", "own"}, w.passkeys(ctx, t, alice))
		answers, err := w.s.Answers(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, []string{identity.WayPasskey}, answers)
		assert.False(t, w.account(ctx, t, alice).TotpRequired, "no second step is asked that nothing could answer")
		left := w.names(ctx, t, alice)
		assert.Len(t, left, 2)
		assert.Contains(t, left, "alice@example.com")
		assert.Contains(t, left, "+15550101")
		for _, id := range []string{address, number} {
			assert.Equal(t, heldRow{
				State: identity.IdentifierTakenBack, Reason: takenByAddress, TenantID: acme, AtMs: profileStart,
			}, w.row(ctx, t, id))
		}
		assert.Equal(t, map[heldWay]string{{door.HeldPasskey, "beta's"}: beta}, w.counted(ctx, t, alice))

		assert.Equal(t, whyTakenBack, w.endedFor(ctx, t, byPasskey))
		assert.Equal(t, whyTakenBack, w.endedFor(ctx, t, byAddress))
		assert.Empty(t, w.endedFor(ctx, t, byBoth), "it was opened by the person's own number too")
		assert.Empty(t, w.endedFor(ctx, t, byOwn))
		assert.ElementsMatch(t, []string{address, number}, w.ended.read(&w.ended.appPasswords))
		assert.ElementsMatch(t, []string{"planted@mail.example", "+15550102", "alice@example.com", "+15550101"}, w.ended.read(&w.ended.proofs),
			"a proof under a name of their own may have been made with the password that went")

		ways, err = drops(ctx, w, alice, acme)
		require.NoError(t, err)
		assert.Zero(t, ways, "again")
		assert.Len(t, w.names(ctx, t, alice), 2)
		assert.Len(t, w.passkeys(ctx, t, alice), 2)
	})

	t.Run("an authenticator with its codes counts as two", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		w.authenticator(ctx, t, alice)
		w.giveCodes(ctx, t, alice)
		w.counts(ctx, t, alice, acme, heldWay{door.HeldAuthenticator, ""}, heldWay{door.HeldRecoveryCodes, ""})
		ways, err := drops(ctx, w, alice, acme)
		require.NoError(t, err)
		assert.Equal(t, 2, ways)
		assert.Empty(t, w.ended.read(&w.ended.appPasswords))
	})

	t.Run("nothing counts as this company's", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		w.passkey(ctx, t, alice, "beta's")
		w.counts(ctx, t, alice, beta, heldWay{door.HeldPasskey, "beta's"})
		ways, err := drops(ctx, w, alice, acme)
		require.NoError(t, err)
		assert.Zero(t, ways)
		assert.Empty(t, w.ended.read(&w.ended.proofs), "nothing went, so what they proved goes on")
		assert.Len(t, w.passkeys(ctx, t, alice), 1)
		assert.Len(t, w.names(ctx, t, alice), 1, "an address of the company's is taken back by its name, not here")
	})

	t.Run("no company is named", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		w.passkey(ctx, t, alice, "planted")
		w.counts(ctx, t, alice, acme, heldWay{door.HeldPasskey, "planted"})
		_, err := drops(ctx, w, alice, "")
		requireProfileFault(t, err)
		assert.Len(t, w.passkeys(ctx, t, alice), 1)
		assert.Len(t, w.counted(ctx, t, alice), 1)
	})
}

// heldDropped is what dropMarked says went: how many ways, by which ids a session may have been proved, and which names.
type heldDropped struct {
	ways  int
	ids   []string
	names []string
}

func (w *heldWorld) dropped(ctx context.Context, userID, tenantID string, identifiersOnly bool) (heldDropped, error) {
	return heldIn(ctx, w, userID, func(ctx context.Context) (heldDropped, error) {
		ways, ids, ended, err := w.s.dropMarked(ctx, userID, tenantID, identifiersOnly)
		return heldDropped{ways: ways, ids: ids, names: heldValues(ended)}, err
	})
}

func TestDropMarked(t *testing.T) {
	t.Parallel()

	for _, c := range []struct{ kind, gone string }{
		{door.HeldPassword, identity.WayPassword},
		{door.HeldAuthenticator, identity.WayAuthenticator},
		{door.HeldRecoveryCodes, identity.WayRecoveryCode},
	} {
		t.Run(c.kind, func(t *testing.T) {
			t.Parallel()
			a := newHeldAsk(t)
			a.password()
			a.passkey("own")
			a.w.authenticator(a.ctx, t, a.alice)
			a.codes()
			a.w.counts(a.ctx, t, a.alice, a.acme, heldWay{c.kind, ""})
			before, err := a.w.s.Answers(a.ctx, a.alice)
			require.NoError(t, err)

			got, err := a.w.dropped(a.ctx, a.alice, a.acme, false)
			require.NoError(t, err)
			assert.Equal(t, 1, got.ways)
			assert.Empty(t, got.ids, "no proof of a session names it")
			assert.Empty(t, got.names)
			after, err := a.w.s.Answers(a.ctx, a.alice)
			require.NoError(t, err)
			assert.Equal(t, slices.DeleteFunc(before, func(way string) bool { return way == c.gone }), after)
			assert.Equal(t, c.kind != door.HeldAuthenticator, a.w.account(a.ctx, t, a.alice).TotpRequired)
			assert.Empty(t, a.w.counted(a.ctx, t, a.alice))
		})
	}

	t.Run("passkeys and names", func(t *testing.T) {
		t.Parallel()
		a := newHeldAsk(t)
		a.passkey("own")
		a.passkey("planted")
		a.gives(profileEmail("alice@example.com"))
		number := a.w.gives(a.ctx, t, a.alice, profilePhone("+15550102"))
		a.w.counts(a.ctx, t, a.alice, a.acme, heldWay{door.HeldPasskey, "planted"}, heldWay{door.HeldIdentifier, number})
		got, err := a.w.dropped(a.ctx, a.alice, a.acme, false)
		require.NoError(t, err)
		assert.Equal(t, heldDropped{ways: 2, ids: []string{"planted", number}, names: []string{"+15550102"}}, got)
		assert.Equal(t, []string{"own"}, a.w.passkeys(a.ctx, t, a.alice))
		assert.Len(t, a.w.names(a.ctx, t, a.alice), 1)
	})

	t.Run("names alone", func(t *testing.T) {
		t.Parallel()
		a := newHeldAsk(t)
		beta := a.w.company(a.ctx, t, "Beta", "beta.example")
		a.passkey("planted")
		a.password()
		atAcme := a.w.gives(a.ctx, t, a.alice, profileEmail("alice@acme.example"))
		planted := a.w.gives(a.ctx, t, a.alice, profileEmail("planted@beta.example"))
		betas := a.w.gives(a.ctx, t, a.alice, profileEmail("alice@mail.example"))
		a.w.counts(a.ctx, t, a.alice, a.acme, heldWay{door.HeldPasskey, "planted"}, heldWay{door.HeldPassword, ""},
			heldWay{door.HeldIdentifier, atAcme}, heldWay{door.HeldIdentifier, planted})
		a.w.counts(a.ctx, t, a.alice, beta, heldWay{door.HeldIdentifier, betas})

		got, err := a.w.dropped(a.ctx, a.alice, a.acme, true)
		require.NoError(t, err)
		assert.Equal(t, heldDropped{ways: 1, ids: []string{planted}, names: []string{"planted@beta.example"}}, got)
		assert.Equal(t, []string{"planted"}, a.w.passkeys(a.ctx, t, a.alice))
		assert.Equal(t, map[heldWay]string{
			{door.HeldPasskey, "planted"}: a.acme, {door.HeldPassword, ""}: a.acme, {door.HeldIdentifier, atAcme}: a.acme,
			{door.HeldIdentifier, betas}: beta,
		}, a.w.counted(a.ctx, t, a.alice))
	})

	t.Run("no mark at all", func(t *testing.T) {
		t.Parallel()
		a := newHeldAsk(t)
		a.passkey("own")
		a.gives(profileEmail("alice@acme.example"))
		for _, identifiersOnly := range []bool{false, true} {
			got, err := a.w.dropped(a.ctx, a.alice, a.acme, identifiersOnly)
			require.NoError(t, err)
			assert.Zero(t, got.ways)
			assert.Empty(t, got.ids)
			assert.Empty(t, got.names)
		}
		assert.Len(t, a.w.passkeys(a.ctx, t, a.alice), 1)
		assert.Len(t, a.w.names(a.ctx, t, a.alice), 1)
	})

	t.Run("an answer there is not", func(t *testing.T) {
		t.Parallel()
		a := newHeldAsk(t)
		requireProfileFault(t, a.w.s.dropAnswer(a.ctx, a.alice, "a fingerprint"))
	})
}

func TestEndSource(t *testing.T) {
	t.Parallel()

	ends := func(ctx context.Context, w *heldWorld, kind, source string) (int, error) {
		ended := 0
		err := w.db.InTx(ctx, func(ctx context.Context) error {
			var err error
			ended, err = w.s.EndSource(ctx, kind, source)
			return err
		})
		return ended, err
	}

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		ended, err := ends(ctx, w, identity.KindCompany, "a connection")
		require.NoError(t, err)
		assert.Zero(t, ended)
	})

	t.Run("one more than are ended at a time", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"),
			heldAt(identity.KindCompany, "another connection", "alice@acme.example"),
			heldAt(identity.KindProvider, "a connection", "alice@acme.example"))
		_, err := w.db.Exec(ctx, `
			INSERT INTO identifiers (id, project_id, user_id, kind, source, value, state, added_at_ms)
			SELECT $2::text || '-' || n, $1::text, $2, 'company', 'a connection', 'subject ' || n, 'active', $3::bigint
			FROM generate_series(1, $4::int) AS n`,
			identity.ProjectOf(ctx).ID, alice, profileStart-profileDay, sourceAtOnce+1)
		require.NoError(t, err)
		open := w.session(ctx, t, alice, identity.SessionProof{IdentifierID: alice + "-1", Way: identity.WayCompany, Source: "a connection"})

		ended, err := ends(ctx, w, identity.KindCompany, "a connection")
		require.NoError(t, err)
		assert.Equal(t, sourceAtOnce+1, ended)
		assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, Reason: identity.TakenWithDomain, AtMs: profileStart},
			w.row(ctx, t, alice+"-1"), "no company took it back from its holder")
		left := w.names(ctx, t, alice)
		assert.True(t, left["alice@acme.example"].IsMain, "the account keeps its address")
		assert.Empty(t, w.endedFor(ctx, t, open), "whoever is in stays in")
		assert.Equal(t, 2, profileRead[int](ctx, t, w.db, `
			SELECT count(*) FROM identifiers
			WHERE project_id = $1 AND kind IN ('company', 'provider') AND state = 'active'`, identity.ProjectOf(ctx).ID),
			"another connection, and a provider that is called the same")
	})

	t.Run("a sign-in by it at the same moment", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		id := w.gives(ctx, t, alice, heldAt(identity.KindCompany, "a connection", "alice@acme.example"))
		errs := profileAtOnce(2, func(n int) error {
			if n == 0 {
				_, err := ends(ctx, w, identity.KindCompany, "a connection")
				return err
			}
			return w.db.InTx(ctx, func(ctx context.Context) error { return w.s.Proved(ctx, id, profileStart) })
		})
		require.NoError(t, errs[0])
		if errs[1] != nil {
			requireProfileRefusal(t, errs[1], connect.CodeFailedPrecondition, refusal.IdentifierUnknown)
		}
		assert.Equal(t, identity.IdentifierTakenBack, w.row(ctx, t, id).State, "it was before, or it found nothing")
	})
}

// aside switches names of an account off, and returns those it changed.
func (w *heldWorld) aside(ctx context.Context, t *testing.T, userID string, ids ...string) []identity.Identifier {
	t.Helper()
	changed, err := heldIn(ctx, w, userID, func(ctx context.Context) ([]identity.Identifier, error) {
		return w.s.SetAside(ctx, userID, ids)
	})
	require.NoError(t, err)
	return changed
}

// back switches names of an account on again, and returns those it changed.
func (w *heldWorld) back(ctx context.Context, t *testing.T, userID string, ids ...string) []identity.Identifier {
	t.Helper()
	changed, err := heldIn(ctx, w, userID, func(ctx context.Context) ([]identity.Identifier, error) {
		return w.s.PutBack(ctx, userID, ids)
	})
	require.NoError(t, err)
	return changed
}

func TestSetAside(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
	username := w.gives(ctx, t, alice, profileUsername("alice"))
	off := w.gives(ctx, t, alice, profileEmail("off@acme.example", profileState(identity.IdentifierSuspended)))
	offered := w.gives(ctx, t, alice, profileEmail("offered@acme.example", profileState(identity.IdentifierOffered)))
	unproved := w.gives(ctx, t, alice, profileEmail("unproved@acme.example", profileUnproved))
	bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example"))
	bobs := w.names(ctx, t, bob)["bob@acme.example"].ID
	address := w.names(ctx, t, alice)["alice@acme.example"].ID
	dead, works := w.link(ctx, t, alice, "alice@acme.example"), w.link(ctx, t, alice, "alice@example.com")

	changed := w.aside(ctx, t, alice, address, username, off, offered, unproved, bobs, "nobody's")
	assert.Equal(t, []string{"alice", "alice@acme.example"}, heldValues(changed))
	for _, row := range changed {
		assert.Equal(t, identity.IdentifierSuspended, row.State)
	}

	names := w.names(ctx, t, alice)
	assert.True(t, names["alice@example.com"].IsMain)
	assert.Equal(t, identity.IdentifierActive, names["alice@example.com"].State)
	assert.Equal(t, identity.IdentifierOffered, names["offered@acme.example"].State)
	assert.Equal(t, identity.IdentifierUnproved, names["unproved@acme.example"].State)
	assert.Equal(t, identity.IdentifierActive, w.row(ctx, t, bobs).State)
	assert.False(t, w.linkWorks(ctx, t, dead))
	assert.True(t, w.linkWorks(ctx, t, works))

	name := profileEmail("alice@acme.example")
	name.ID, name.ProjectID, name.UserID = identity.NewID(), identity.ProjectOf(ctx).ID, bob
	added, err := w.s.d.Identifiers.Insert(ctx, name)
	require.NoError(t, err)
	assert.False(t, added, "nobody else can have it meanwhile")

	assert.Empty(t, w.aside(ctx, t, alice, address, username), "again")
	assert.Empty(t, w.aside(ctx, t, alice))
	assert.True(t, w.names(ctx, t, alice)["alice@example.com"].IsMain)
}

func TestPutBack(t *testing.T) {
	t.Parallel()

	t.Run("as it was", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
		on := w.gives(ctx, t, alice, profilePhone("+15550101"))
		before := w.names(ctx, t, alice)
		address := before["alice@acme.example"].ID
		sid := w.session(ctx, t, alice, heldCode(address))

		require.Len(t, w.aside(ctx, t, alice, address), 1)
		w.passes(profileDay)
		back := w.back(ctx, t, alice, address, on, "nobody's")
		assert.Equal(t, []string{"alice@acme.example"}, heldValues(back), "one that is on is not among them")
		assert.Equal(t, before, w.names(ctx, t, alice))
		proofs, err := w.s.d.Proved.Of(ctx, sid)
		require.NoError(t, err)
		require.Len(t, proofs, 1, "its proof from before still counts")
		assert.Equal(t, address, proofs[0].IdentifierID)
	})

	t.Run("it is not the main one again where another is", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"), profileEmail("alice@example.com"))
		address := w.names(ctx, t, alice)["alice@acme.example"].ID
		require.Len(t, w.aside(ctx, t, alice, address), 1)
		require.Len(t, w.back(ctx, t, alice, address), 1)
		after := w.names(ctx, t, alice)
		assert.Equal(t, identity.IdentifierActive, after["alice@acme.example"].State)
		assert.False(t, after["alice@acme.example"].IsMain)
		assert.True(t, after["alice@example.com"].IsMain)
	})

	t.Run("one that was taken back meanwhile", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{Name: "Alice"})
		id := w.gives(ctx, t, alice, profileEmail("alice@acme.example", profileState(identity.IdentifierSuspended)))
		_, err := w.takes(ctx, heldName("alice@acme.example"), acme)
		require.NoError(t, err)
		assert.Empty(t, w.back(ctx, t, alice, id))
		assert.Equal(t, identity.IdentifierTakenBack, w.row(ctx, t, id).State)
	})
}

// asksBy has an account ask a company to let it go by one of its names, which counts as that company's way.
func (w *heldWorld) asksBy(ctx context.Context, t *testing.T, userID, tenantID, identifierID string, atMs int64) {
	t.Helper()
	w.counts(ctx, t, userID, tenantID, heldWay{door.HeldIdentifier, identifierID})
	asked, err := w.s.d.Marks.AskRelease(ctx, userID, identifierID, tenantID, atMs)
	require.NoError(t, err)
	require.True(t, asked)
}

func TestAsks(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example"))
	asks := func(tenantID string) []string {
		ids, err := heldIn(ctx, w, alice, func(ctx context.Context) ([]string, error) { return w.s.Asks(ctx, alice, tenantID) })
		require.NoError(t, err)
		return ids
	}
	quiet := w.gives(ctx, t, alice, profilePhone("+15550101"))
	w.counts(ctx, t, alice, acme, heldWay{door.HeldIdentifier, quiet})
	assert.Empty(t, asks(acme), "one that counts as the company's asks nothing by that")

	later, first := w.gives(ctx, t, alice, profileEmail("later@example.com")), w.gives(ctx, t, alice, profileEmail("first@example.com"))
	gone, betas := w.gives(ctx, t, alice, profileEmail("gone@example.com")), w.gives(ctx, t, alice, profileEmail("beta@example.com"))
	w.asksBy(ctx, t, alice, acme, later, profileStart-1)
	w.asksBy(ctx, t, alice, acme, first, profileStart-2)
	w.asksBy(ctx, t, alice, acme, gone, profileStart-3)
	w.asksBy(ctx, t, alice, beta, betas, profileStart-4)
	_, err := w.s.d.Identifiers.End(ctx, []string{gone}, "", "", profileStart)
	require.NoError(t, err)
	assert.Equal(t, []string{first, later}, asks(acme), "who asked first is first, and an address that was taken off asks nothing")
	assert.Equal(t, []string{betas}, asks(beta))
	assert.Empty(t, asks("nobody's"))
}

func TestLetGo(t *testing.T) {
	t.Parallel()
	w, ctx := newHeldWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("planted@mail.example"))
	planted := w.names(ctx, t, alice)["planted@mail.example"].ID
	atAcme := w.gives(ctx, t, alice, profileEmail("alice@acme.example"))
	own := w.gives(ctx, t, alice, profileEmail("alice@example.com", func(name *identity.Identifier) { name.AddedAtMs-- }))
	number := w.gives(ctx, t, alice, profilePhone("+15550102"))
	betas := w.gives(ctx, t, alice, profilePhone("+15550103"))
	w.passkey(ctx, t, alice, "a phone's")
	w.password(ctx, t, alice)
	w.asksBy(ctx, t, alice, acme, planted, profileStart-3)
	w.asksBy(ctx, t, alice, acme, own, profileStart-2)
	w.asksBy(ctx, t, alice, acme, atAcme, profileStart-1)
	w.counts(ctx, t, alice, acme, heldWay{door.HeldIdentifier, number}, heldWay{door.HeldPasskey, "a phone's"}, heldWay{door.HeldPassword, ""})
	w.counts(ctx, t, alice, beta, heldWay{door.HeldIdentifier, betas})

	removed, err := heldIn(ctx, w, alice, func(ctx context.Context) ([]string, error) { return w.s.LetGo(ctx, alice, acme, own) })
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{planted, number}, removed)
	assert.Equal(t, map[heldWay]string{
		{door.HeldIdentifier, atAcme}: acme, {door.HeldIdentifier, betas}: beta,
		{door.HeldPasskey, "a phone's"}: acme, {door.HeldPassword, ""}: acme,
	}, w.counted(ctx, t, alice), "the address that was named is the person's own")

	names := w.names(ctx, t, alice)
	assert.Len(t, names, 3)
	assert.True(t, names["alice@example.com"].IsMain, "the account is not called by what went")
	assert.Equal(t, identity.IdentifierActive, names["alice@acme.example"].State, "the company keeps its own address")
	assert.Equal(t, []string{"a phone's"}, w.passkeys(ctx, t, alice))
	asks, err := heldIn(ctx, w, alice, func(ctx context.Context) ([]string, error) { return w.s.Asks(ctx, alice, acme) })
	require.NoError(t, err)
	assert.Empty(t, asks)
	has, err := w.s.HasWayIn(ctx, alice)
	require.NoError(t, err)
	assert.True(t, has)
}

func TestRevalue(t *testing.T) {
	t.Parallel()
	const before, after = "alice@acme-old.example", "alice@acme.example"

	revalues := func(ctx context.Context, w *heldWorld, userID, id, value string) (bool, error) {
		return heldIn(ctx, w, userID, func(ctx context.Context) (bool, error) { return w.s.Revalue(ctx, userID, id, value) })
	}

	t.Run("free", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		was := w.names(ctx, t, alice)[before]
		joined, err := revalues(ctx, w, alice, was.ID, after)
		require.NoError(t, err)
		assert.False(t, joined)
		was.Value = after // The address stays as it was typed.
		assert.Equal(t, map[string]identity.Identifier{after: was}, w.names(ctx, t, alice))
	})

	t.Run("a username with the domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileUsername(before))
		joined, err := revalues(ctx, w, alice, w.names(ctx, t, alice)[before].ID, after)
		require.NoError(t, err)
		assert.False(t, joined)
		assert.Equal(t, identity.KindUsername, w.names(ctx, t, alice)[after].Kind)
	})

	t.Run("the account has both", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(after))
		goes := w.names(ctx, t, alice)[after].ID
		stays := w.gives(ctx, t, alice, profileEmail(before, profileRecovery, heldProvedAt(profileStart-profileDay)))
		w.counts(ctx, t, alice, acme, heldWay{door.HeldIdentifier, goes})
		issued := w.issues(ctx, t, alice)
		signedIn := w.session(ctx, t, alice, heldCode(goes))

		joined, err := revalues(ctx, w, alice, stays, after)
		require.NoError(t, err)
		assert.True(t, joined)
		names := w.names(ctx, t, alice)
		require.Len(t, names, 1)
		left := names[after]
		assert.Equal(t, stays, left.ID, "the one proved later")
		assert.Equal(t, before, left.Address)
		assert.Equal(t, identity.ForSignIn, left.Use, "the account signs in with the name as before")
		assert.True(t, left.IsMain)
		assert.Equal(t, map[heldWay]string{{door.HeldIdentifier, stays}: acme}, w.counted(ctx, t, alice))
		assert.Equal(t, heldRow{State: identity.IdentifierTakenBack, Reason: identity.TakenWithDomain, AtMs: profileStart}, w.row(ctx, t, goes))
		assert.Equal(t, []string{goes + " to " + stays}, w.ended.read(&w.ended.appPasswords), "a mail app goes on with the password it has")
		assert.Equal(t, issued, w.account(ctx, t, alice).AccountAddress)
		assert.Empty(t, w.endedFor(ctx, t, signedIn), "nobody is signed out by it")
		proofs, err := w.s.d.Proved.Of(ctx, signedIn)
		require.NoError(t, err)
		require.Len(t, proofs, 1)
		assert.Equal(t, stays, proofs[0].IdentifierID, "what was proved with one name counts for the one that stays")
	})

	t.Run("the one that gets the value goes", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		goes := w.names(ctx, t, alice)[before].ID
		stays := w.gives(ctx, t, alice, profileEmail(after, heldProvedAt(profileStart-profileDay)))
		joined, err := revalues(ctx, w, alice, goes, after)
		require.NoError(t, err)
		assert.True(t, joined)
		names := w.names(ctx, t, alice)
		require.Len(t, names, 1)
		assert.Equal(t, stays, names[after].ID)
		assert.True(t, names[after].IsMain)
	})

	t.Run("a place hangs on the one proved first", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme := w.company(ctx, t, "Acme")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		stays := w.names(ctx, t, alice)[before].ID
		goes := w.gives(ctx, t, alice, profileEmail(after, heldProvedAt(profileStart-profileDay)))
		w.place(ctx, t, acme, alice, stays, roleMember)
		joined, err := revalues(ctx, w, alice, stays, after)
		require.NoError(t, err)
		assert.True(t, joined)
		assert.Equal(t, stays, w.names(ctx, t, alice)[after].ID)
		assert.Equal(t, identity.IdentifierTakenBack, w.row(ctx, t, goes).State)
		assert.Equal(t, stays, w.placeOf(ctx, t, acme, alice))
	})

	t.Run("a place hangs on each", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		goes := w.names(ctx, t, alice)[before].ID
		stays := w.gives(ctx, t, alice, profileEmail(after, heldProvedAt(profileStart-profileDay)))
		w.place(ctx, t, acme, alice, goes, roleMember)
		w.place(ctx, t, beta, alice, stays, roleMember)
		joined, err := revalues(ctx, w, alice, goes, after)
		require.NoError(t, err)
		assert.True(t, joined)
		assert.Equal(t, stays, w.placeOf(ctx, t, acme, alice), "the place moved")
		assert.Equal(t, stays, w.placeOf(ctx, t, beta, alice))
	})

	t.Run("another account has it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail(before))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail(after))
		_, err := revalues(ctx, w, alice, w.names(ctx, t, alice)[before].ID, after)
		requireProfileFault(t, err)
		assert.Contains(t, w.names(ctx, t, alice), before)
		assert.Contains(t, w.names(ctx, t, bob), after)
	})

	t.Run("the account does not have it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newHeldWorld(t)
		alice, bob := w.person(ctx, t, identity.User{Name: "Alice"}), w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail(before))
		id := w.names(ctx, t, bob)[before].ID
		_, err := revalues(ctx, w, alice, id, after)
		requireProfileFault(t, err)
		assert.Contains(t, w.names(ctx, t, bob), before)
	})

	for name, row := range map[string]identity.Identifier{
		"an address kept under the key in use":      heldKept("second-key", 2, before),
		"an address kept under the key from before": heldKept("first-key", 1, before),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newHeldWorld(t)
			ctx = w.keepsDigests(ctx, 2, "second-key", "first-key")
			alice := w.person(ctx, t, identity.User{Name: "Alice"}, row)
			id := w.names(ctx, t, alice)[row.Value].ID
			_, err := revalues(ctx, w, alice, id, heldDigest("second-key", after))
			requireProfileFault(t, err)

			joined, err := revalues(ctx, w, alice, id, after)
			require.NoError(t, err)
			assert.False(t, joined)
			names := w.names(ctx, t, alice)
			require.Len(t, names, 1)
			kept := names[heldDigest("second-key", after)]
			assert.Equal(t, int32(2), kept.ValueKeyVersion)
			assert.Empty(t, kept.Address, "the address itself is written nowhere")
		})
	}
}

func TestStaysBefore(t *testing.T) {
	t.Parallel()
	named := func(id string, provedAtMs int64, change ...func(*identity.Identifier)) identity.Identifier {
		name := profileEmail("alice@acme.example", append(change, heldProvedAt(provedAtMs))...)
		name.ID = id
		return name
	}
	hangsOn := func(ids ...string) []identity.TenantMembership {
		places := make([]identity.TenantMembership, len(ids))
		for i, id := range ids {
			places[i] = identity.TenantMembership{IdentifierID: id}
		}
		return places
	}
	off := profileState(identity.IdentifierSuspended)
	for _, c := range []struct {
		name        string
		stays, goes identity.Identifier
		places      []identity.TenantMembership
	}{
		{"the one proved later", named("b", 2), named("a", 1), nil},
		{"the one a place hangs on, although it was proved first", named("b", 1), named("a", 2), hangsOn("c", "b")},
		{"the one proved later, where a place hangs on each", named("b", 2), named("a", 1), hangsOn("a", "b")},
		{"the one that signs in, although it was proved first", named("b", 1), named("a", 2, off), nil},
		{"the one a place hangs on, although it is switched off", named("b", 1, off), named("a", 2), hangsOn("b")},
		{"two alike: always the same one", named("a", 1), named("b", 1), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.True(t, staysBefore(c.stays, c.goes, c.places))
			assert.False(t, staysBefore(c.goes, c.stays, c.places))
		})
	}
}
