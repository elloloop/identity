package account

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestCheckChanges(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]Changes{
		"the main one":              {Main: new(true)},
		"for signing in":            {Use: new(identity.ForSignIn)},
		"for recovery":              {Use: new(identity.ForRecovery)},
		"findable":                  {Findable: new(true)},
		"no longer findable":        {Findable: new(false)},
		"the main one and findable": {Main: new(true), Findable: new(true)},
		"the main one, for signing in, and findable":  {Main: new(true), Use: new(identity.ForSignIn), Findable: new(true)},
		"for recovery and no longer findable":         {Use: new(identity.ForRecovery), Findable: new(false)},
		"an offered address is taken":                 {Accept: new(true)},
		"a company is asked to let the account go":    {AskRelease: new(true)},
		"a company is not asked to let it go anymore": {AskRelease: new(false)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, checkChanges(c))
		})
	}
	for name, c := range map[string]Changes{
		"nothing":                              {},
		"not the main one":                     {Main: new(false)},
		"a use nobody knows":                   {Use: new("anything")},
		"no use":                               {Use: new("")},
		"the main one for recovery":            {Main: new(true), Use: new(identity.ForRecovery)},
		"an offered address is not taken":      {Accept: new(false)},
		"taken and the main one":               {Accept: new(true), Main: new(true)},
		"taken and for recovery":               {Accept: new(true), Use: new(identity.ForRecovery)},
		"taken and findable":                   {Accept: new(true), Findable: new(true)},
		"taken and a company is asked":         {Accept: new(true), AskRelease: new(true)},
		"a company is asked and the main one":  {AskRelease: new(true), Main: new(true)},
		"a company is asked and a use":         {AskRelease: new(true), Use: new(identity.ForSignIn)},
		"a company is not asked, and findable": {AskRelease: new(false), Findable: new(true)},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			t.Parallel()
			requireProfileRefusal(t, checkChanges(c), connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid)
		})
	}
}

func TestFitsChange(t *testing.T) {
	t.Parallel()
	const isMain, signsIn, recovers, findable = "the main one", "for signing in", "for recovery", "findable"
	changes := map[string]Changes{
		isMain: {Main: new(true)}, signsIn: {Use: new(identity.ForSignIn)}, recovers: {Use: new(identity.ForRecovery)},
		findable: {Findable: new(true)},
	}
	email, phone := profileEmail("alice@example.com"), profilePhone("+15550101")
	for name, tt := range map[string]struct {
		row        identity.Identifier
		noRecovery bool
		fits       []string
	}{
		"an address":              {row: email, fits: []string{isMain, signsIn, recovers}},
		"a number":                {row: phone, fits: []string{isMain, signsIn, recovers, findable}},
		"a username":              {row: profileUsername("alice"), fits: []string{isMain}},
		"an account at Google":    {row: profileName(identity.Identifier{Kind: identity.KindProvider, Source: "google", Value: "1"})},
		"a company's own sign-in": {row: profileName(identity.Identifier{Kind: identity.KindCompany, Source: "connection", Value: "1"})},
		"an address for recovery": {row: profileEmail("alice@example.com", profileRecovery), fits: []string{signsIn, recovers}},
		"a number an admin typed": {
			row: profilePhone("+15550101", func(i *identity.Identifier) { i.ProvedAtMs = 0 }), fits: []string{isMain, signsIn, recovers},
		},
		"an address where none is for recovery": {row: email, noRecovery: true, fits: []string{isMain, signsIn}},
		"a number where none is for recovery":   {row: phone, noRecovery: true, fits: []string{isMain, signsIn, findable}},
		"a number nobody proved":                {row: profilePhone("+15550101", profileUnproved)},
		"an offered address":                    {row: profileEmail("alice@example.com", profileState(identity.IdentifierOffered))},
		"a suspended address":                   {row: profileEmail("alice@example.com", profileState(identity.IdentifierSuspended))},
		"an address that was taken back":        {row: profileEmail("alice@example.com", profileState(identity.IdentifierTakenBack))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for what, c := range changes {
				err := fitsChange(tt.row, c, !tt.noRecovery)
				if slices.Contains(tt.fits, what) {
					require.NoError(t, err, what)
					continue
				}
				require.Error(t, err, what)
				requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
			}
		})
	}

	t.Run("one for recovery may become the main one that signs in", func(t *testing.T) {
		t.Parallel()
		row := profileEmail("alice@example.com", profileRecovery)
		require.NoError(t, fitsChange(row, Changes{Main: new(true), Use: new(identity.ForSignIn)}, false))
	})
}

func TestMainAmong(t *testing.T) {
	t.Parallel()
	assert.Nil(t, mainAmong(nil))
	rows := []identity.Identifier{{ID: "a"}, {ID: "b", IsMain: true}, {ID: "c"}}
	assert.Equal(t, &rows[1], mainAmong(rows))
	rows[1].IsMain = false
	assert.Nil(t, mainAmong(rows))
}

func TestHowAMessageCallsAnIdentifier(t *testing.T) {
	t.Parallel()
	atGoogle := func(address string, version int32) identity.Identifier {
		return profileName(identity.Identifier{
			Kind: identity.KindProvider, Source: "google", Value: "10769", Address: address, Domain: "acme.example", ValueKeyVersion: version,
		})
	}
	typed := profileEmail("alice@mail.acme.example", func(i *identity.Identifier) { i.Value = "alice@acme.example" })
	for name, tt := range map[string]struct {
		row      identity.Identifier
		mailedAt string
		called   string
	}{
		"an address as it was typed":        {typed, "alice@mail.acme.example", "alice@mail.acme.example"},
		"an address kept as a digest":       {namesKeptAs(1, "alice@acme.example"), "", "•••@acme.example"},
		"a number":                          {profilePhone("+15550101"), "", "+15550101"},
		"a username":                        {profileUsername("alice"), "", "alice"},
		"an account that names an address":  {atGoogle("alice@acme.example", 0), "", "alice@acme.example"},
		"an account that names a digest":    {atGoogle(namesDigest(1, "alice@acme.example"), 1), "", "•••@acme.example"},
		"an account that names none at all": {profileName(identity.Identifier{Kind: identity.KindProvider, Value: "1"}), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.mailedAt, mailableAt(tt.row))
			assert.Equal(t, tt.called, calledInMail(tt.row))
		})
	}
}

// makesMain makes one of an account's identifiers its main one, with the account locked as its callers have it.
func (w *identifiersWorld) makesMain(ctx context.Context, userID, identifierID string) error {
	_, err := heldIn(ctx, w.heldWorld, userID, func(ctx context.Context) (struct{}, error) {
		row, err := w.s.d.Identifiers.ByID(ctx, userID, identifierID)
		if err != nil {
			return struct{}{}, err
		}
		return struct{}{}, w.s.makeMain(ctx, identity.User{ID: userID}, *row)
	})
	return err
}

func TestMakeMain(t *testing.T) {
	t.Parallel()

	t.Run("in place of another, whose holder is told", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		work := w.gives(ctx, t, alice, profileEmail("alice@acme.example"))

		require.NoError(t, w.makesMain(ctx, alice, work))
		assert.Equal(t, "alice@acme.example", w.mainOf(ctx, t, alice))
		told := []identity.Told{{
			UserID: alice, Typed: "alice@example.com", Fields: map[string]string{"address": "alice@acme.example"},
		}}
		assert.Equal(t, told, w.teller.of(tellMainChanged, alice))

		require.NoError(t, w.makesMain(ctx, alice, work))
		assert.Equal(t, told, w.teller.of(tellMainChanged, alice), "nothing is new the second time")
	})

	t.Run("the first there is", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{})
		phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
		require.Empty(t, w.mainOf(ctx, t, alice))
		require.NoError(t, w.makesMain(ctx, alice, phone))
		assert.Equal(t, "+15550101", w.mainOf(ctx, t, alice))
		assert.Empty(t, w.teller.of(tellMainChanged, alice), "nobody had it before")
	})

	t.Run("two at once leave one", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		others := []string{
			w.gives(ctx, t, alice, profileEmail("alice@acme.example")), w.gives(ctx, t, alice, profilePhone("+15550101")),
		}
		for _, err := range profileAtOnce(len(others), func(n int) error { return w.makesMain(ctx, alice, others[n]) }) {
			require.NoError(t, err)
		}
		mains := 0
		for _, row := range w.names(ctx, t, alice) {
			if row.IsMain {
				mains++
				assert.Contains(t, others, row.ID)
			}
		}
		assert.Equal(t, 1, mains)
		assert.Len(t, w.teller.of(tellMainChanged, alice), 2)
	})
}

// identifiersMembers is a company that does not let a place go to another address.
type identifiersMembers struct{ identity.Members }

func (identifiersMembers) Move(context.Context, string, string, string) error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn, "The place stays where it is.")
}

func TestAccept(t *testing.T) {
	t.Parallel()
	accept := Changes{Accept: new(true)}

	t.Run("it is the account's, and nobody has proved it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call := w.signedIn(ctx, t, alice)

		require.NoError(t, w.s.UpdateIdentifier(call, offer, accept))
		row := w.names(ctx, t, alice)["alice@acme.example"]
		assert.Equal(t, identity.IdentifierActive, row.State)
		assert.Equal(t, acme, row.OfferedByTenantID)
		assert.Zero(t, row.ProvedAtMs)
		assert.Equal(t, "alice@example.com", w.mainOf(ctx, t, alice))
		proved, err := w.s.d.Proved.Of(ctx, identity.CallerOf(call).SID)
		require.NoError(t, err)
		assert.Empty(t, proved, "what the company's door asks of the address is asked still")

		lines := w.lines(ctx, t, auditAddressGiven)
		require.Len(t, lines, 1)
		assert.Equal(t, []string{acme, alice, alice}, []string{lines[0].TenantID, lines[0].Target, lines[0].Actor})
		given := []identity.Event{{
			Type: eventAddressGiven, TenantID: acme, UserID: alice, Address: "alice@acme.example",
		}}
		assert.Equal(t, given, w.events.written)

		require.NoError(t, w.s.UpdateIdentifier(call, offer, accept), "again is as good as once")
		assert.Len(t, w.lines(ctx, t, auditAddressGiven), 1)
		assert.Equal(t, given, w.events.written)
		assert.Empty(t, w.teller.sent)
	})

	t.Run("an account without an address is shown with it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profilePhone("+15550101"))
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		require.NoError(t, w.s.UpdateIdentifier(w.signedIn(ctx, t, alice), offer, accept))
		assert.Equal(t, "alice@acme.example", w.mainOf(ctx, t, alice))
		assert.Equal(t, []identity.Told{{UserID: alice, Fields: map[string]string{"address": "alice@acme.example"}}},
			w.teller.of(tellMainChanged, alice))
	})

	t.Run("the place moves with it", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		own := w.names(ctx, t, alice)["alice@example.com"].ID
		w.place(ctx, t, acme, alice, own, roleMember)
		stays := w.offered(ctx, t, alice, acme, "alice.jones@acme.example", false)
		moves := w.offered(ctx, t, alice, acme, "alice@acme.example", true)
		call := w.signedIn(ctx, t, alice)

		require.NoError(t, w.s.UpdateIdentifier(call, stays, accept))
		assert.Equal(t, own, w.placeOf(ctx, t, acme, alice), "it was offered without the place")
		require.NoError(t, w.s.UpdateIdentifier(call, moves, accept))
		assert.Equal(t, moves, w.placeOf(ctx, t, acme, alice))
	})

	t.Run("a place that cannot move leaves the offer", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		w.s.d.Members = identifiersMembers{}
		acme := w.company(ctx, t, "Acme", "acme.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		own := w.names(ctx, t, alice)["alice@example.com"].ID
		w.place(ctx, t, acme, alice, own, roleMember)
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", true)

		err := w.s.UpdateIdentifier(w.signedIn(ctx, t, alice), offer, accept)
		requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.PlaceAddressNotOwn)
		assert.Equal(t, identity.IdentifierOffered, w.row(ctx, t, offer).State)
		assert.Equal(t, own, w.placeOf(ctx, t, acme, alice))
		assert.Empty(t, w.events.written)
		assert.Empty(t, w.lines(ctx, t, auditAddressGiven))
	})

	t.Run("what is not offered now", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		beta := w.company(ctx, t, "Beta", "beta.example")
		alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
		own := w.names(ctx, t, alice)["alice@example.com"].ID
		offer := w.offered(ctx, t, alice, acme, "alice@acme.example", false)
		call := w.signedIn(ctx, t, alice)
		notOffered := func(t *testing.T, id string) {
			t.Helper()
			err := w.s.UpdateIdentifier(call, id, accept)
			requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierNotOffered)
		}

		notOffered(t, own)
		w.rules.set("acme.example", &identity.Controller{TenantID: beta, Domain: "acme.example"})
		notOffered(t, offer)
		w.rules.set("acme.example", nil)
		notOffered(t, offer)
		assert.Equal(t, identity.IdentifierOffered, w.row(ctx, t, offer).State)

		_, err := w.s.d.Identifiers.End(ctx, []string{offer}, takenByAddress, acme, w.clock.Load())
		require.NoError(t, err)
		err = w.s.UpdateIdentifier(call, offer, accept)
		requireProfileRefusal(t, err, connect.CodeNotFound, refusal.IdentifierUnknown)
		assert.Empty(t, w.events.written)
	})
}

// askedAt is when an account asked a company to let it go by one of its identifiers, or 0.
func (w *identifiersWorld) askedAt(ctx context.Context, t *testing.T, userID, identifierID string) int64 {
	t.Helper()
	marks, err := w.s.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	mark := identifierMark(marks, identifierID)
	require.NotNil(t, mark)
	return mark.ReleaseAskedAtMs
}

// ofOneCompany makes an account with a work address of a new company alone, and with a number that was added by it.
func (w *identifiersWorld) ofOneCompany(ctx context.Context, t *testing.T) (acme, alice, work, phone string) {
	t.Helper()
	acme = w.company(ctx, t, "Acme", "acme.example")
	alice = w.person(ctx, t, identity.User{}, profileEmail("alice@acme.example"))
	work = w.names(ctx, t, alice)["alice@acme.example"].ID
	phone = w.gives(ctx, t, alice, profilePhone("+15550101"))
	w.counts(ctx, t, alice, acme, heldWay{kind: door.HeldIdentifier, id: phone})
	return acme, alice, work, phone
}

func TestAskRelease(t *testing.T) {
	t.Parallel()
	ask, withdraw := Changes{AskRelease: new(true)}, Changes{AskRelease: new(false)}

	t.Run("asked, and taken back", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, alice, _, phone := w.ofOneCompany(ctx, t)
		call := w.signedIn(ctx, t, alice, heldCode(phone))

		require.NoError(t, w.s.UpdateIdentifier(call, phone, ask))
		assert.Equal(t, w.clock.Load(), w.askedAt(ctx, t, alice, phone))
		asked := []identity.Event{{Type: eventReleaseAsked, TenantID: acme, UserID: alice, Address: "+15550101"}}
		assert.Equal(t, asked, w.events.written)

		at := w.clock.Load()
		w.passes(identifiersMinute)
		require.NoError(t, w.s.UpdateIdentifier(call, phone, ask))
		assert.Equal(t, at, w.askedAt(ctx, t, alice, phone), "asked again is asked since then")
		assert.Equal(t, asked, w.events.written)

		require.NoError(t, w.s.UpdateIdentifier(call, phone, withdraw))
		assert.Zero(t, w.askedAt(ctx, t, alice, phone))
		require.NoError(t, w.s.UpdateIdentifier(call, phone, withdraw))
		assert.Equal(t, asked, w.events.written, "the company is not told of what it need not do")

		lines := w.lines(ctx, t, auditReleaseAsked)
		require.Len(t, lines, 2)
		for n, withdrawn := range []bool{true, false} {
			assert.Equal(t, []string{acme, alice}, []string{lines[n].TenantID, lines[n].Target})
			var details map[string]bool
			require.NoError(t, json.Unmarshal(lines[n].Details, &details))
			assert.Equal(t, map[string]bool{"withdrawn": withdrawn}, details)
		}
		assert.Empty(t, w.teller.sent, "whoever keeps the events mails the company")
	})

	t.Run("by two addresses", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, alice, _, phone := w.ofOneCompany(ctx, t)
		home := w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		w.counts(ctx, t, alice, acme, heldWay{kind: door.HeldIdentifier, id: home})
		call := w.signedIn(ctx, t, alice, heldCode(phone), heldCode(home))
		require.NoError(t, w.s.UpdateIdentifier(call, phone, ask))
		require.NoError(t, w.s.UpdateIdentifier(call, home, ask))
		assert.NotZero(t, w.askedAt(ctx, t, alice, phone))
		assert.NotZero(t, w.askedAt(ctx, t, alice, home))
		assert.Equal(t, []string{eventReleaseAsked, eventReleaseAsked}, w.events.of(alice))
	})

	t.Run("not by a session that proved something else, or this too long ago", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		_, alice, work, phone := w.ofOneCompany(ctx, t)
		byWork, byPhone := w.signedIn(ctx, t, alice, heldCode(work)), w.signedIn(ctx, t, alice, heldCode(phone))
		require.NoError(t, w.s.UpdateIdentifier(byPhone, phone, ask))
		w.passes(identity.ProjectOf(ctx).Ways.Times.RecentSeconds*1000 + 1)
		for _, call := range []context.Context{byWork, byPhone, w.signedIn(ctx, t, alice, heldCode(work))} {
			for _, c := range []Changes{ask, withdraw} {
				err := w.s.UpdateIdentifier(call, phone, c)
				requireProfileRefusal(t, err, connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
			}
		}
		assert.NotZero(t, w.askedAt(ctx, t, alice, phone))
		assert.Len(t, w.lines(ctx, t, auditReleaseAsked), 1)
	})

	t.Run("where nobody can be asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newIdentifiersWorld(t)
		acme, alice, work, phone := w.ofOneCompany(ctx, t)
		notAskable := func(call context.Context, id string) {
			for _, c := range []Changes{ask, withdraw} {
				err := w.s.UpdateIdentifier(call, id, c)
				requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierReleaseNotAskable)
			}
		}
		notAskable(w.signedIn(ctx, t, alice, heldCode(work)), work)

		w.gives(ctx, t, alice, profileEmail("alice@example.com"))
		notAskable(w.signedIn(ctx, t, alice, heldCode(phone)), phone)

		bob := w.madeHuman(ctx, t, acme, "bob@acme.example", madeWorking())
		ofBob := w.gives(ctx, t, bob, profilePhone("+15550102"))
		w.counts(ctx, t, bob, acme, heldWay{kind: door.HeldPassword}, heldWay{kind: door.HeldIdentifier, id: ofBob})
		notAskable(w.signedIn(ctx, t, bob, heldCode(ofBob)), ofBob)
		assert.Empty(t, w.lines(ctx, t, auditReleaseAsked))
		assert.Empty(t, w.events.written)
	})
}

func TestAskable(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		change func(v *identity.Visitor, u *identity.User, row *identity.Identifier)
		by     string
	}{
		"a number": {
			change: func(*identity.Visitor, *identity.User, *identity.Identifier) {}, by: "acme",
		},
		"an address at a public provider": {
			change: func(v *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "alice@example.com", "example.com"
				v.PublicMail = map[string]bool{row.ID: true}
			}, by: "acme",
		},
		"an address on a domain nobody verified": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "alice@home.example", "home.example"
			}, by: "acme",
		},
		"an account with a way of its own": {
			change: func(v *identity.Visitor, _ *identity.User, _ *identity.Identifier) {
				v.Credentials = []identity.Credential{{Kind: door.HeldPasskey, ID: "own"}}
			},
		},
		"an account the company made": {
			change: func(_ *identity.Visitor, u *identity.User, _ *identity.Identifier) { u.ManagedByTenantID = "acme" },
		},
		"an account at a provider": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind = identity.KindProvider
			},
		},
		"a number nobody proved": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) { row.ProvedAtMs = 0 },
		},
		"a suspended number": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.State = identity.IdentifierSuspended
			},
		},
		"a number that only gets the account back": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) { row.Use = identity.ForRecovery },
		},
		"an address on the company's own domain": {
			change: func(v *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "a@acme.example", "acme.example"
				v.ControlledBy[row.ID] = "acme"
			},
		},
		"an address the company gave": {
			change: func(v *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "a@acme.example", "acme.example"
				row.ProvedAtMs, row.OfferedByTenantID = 0, "acme"
				v.ControlledBy[row.ID] = "acme"
			},
		},
		"an address the company gave, on a domain it lost since": {
			change: func(_ *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "a@acme.example", "acme.example"
				row.ProvedAtMs, row.OfferedByTenantID = 0, "acme"
			},
		},
		"an address on another company's domain": {
			change: func(v *identity.Visitor, _ *identity.User, row *identity.Identifier) {
				row.Kind, row.Value, row.Domain = identity.KindEmail, "alice@beta.example", "beta.example"
				v.ControlledBy[row.ID] = "beta"
			},
		},
		"a number that counts as nobody's": {
			change: func(v *identity.Visitor, _ *identity.User, _ *identity.Identifier) { v.UnderTenant = nil },
		},
		"a number that counts as another company's": {
			change: func(v *identity.Visitor, _ *identity.User, _ *identity.Identifier) {
				v.UnderTenant[0].TenantID = "beta"
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			work, row := profileEmail("alice@acme.example"), profilePhone("+15550101")
			work.ID, row.ID = "work", "phone"
			v := identity.Visitor{
				UserID: "alice", Project: identity.ProjectWays{OwnAddresses: "any"}, ControlledBy: map[string]string{"work": "acme"},
				UnderTenant: []identity.CredentialUnderTenant{
					{UserID: "alice", Kind: door.HeldIdentifier, CredentialID: "phone", TenantID: "acme"},
				},
			}
			u := identity.User{ID: "alice"}
			tt.change(&v, &u, &row)
			v.Identifiers = []identity.Identifier{work, row}
			by, ok := askable(v, u, row)
			assert.Equal(t, tt.by, by)
			assert.Equal(t, tt.by != "", ok)
		})
	}
}

func TestProvedHere(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	home, phone := w.names(ctx, t, alice)["alice@example.com"].ID, w.gives(ctx, t, alice, profilePhone("+15550101"))
	w.passkey(ctx, t, alice, "a passkey")
	here := func(call context.Context) bool {
		proved, err := w.s.provedHere(call, phone)
		require.NoError(t, err)
		refused := w.s.needProvedHere(call, phone)
		if proved {
			require.NoError(t, refused)
			return true
		}
		requireProfileRefusal(t, refused, connect.CodePermissionDenied, refusal.IdentifierReleaseUnproved)
		return false
	}

	call := w.signedIn(ctx, t, alice, heldCode(home), heldCode(phone))
	assert.True(t, here(call))
	assert.False(t, here(w.signedIn(ctx, t, alice, heldCode(home))), "another session of hers proved it")
	assert.False(t, here(w.signedIn(ctx, t, alice, heldKey("a passkey"))))
	earlier := identity.SessionProof{IdentifierID: phone, Way: identity.WayEarlier}
	assert.False(t, here(w.signedIn(ctx, t, alice, earlier)), "how it was proved was not kept")
	assert.False(t, here(profileCredential(ctx, "backend")), "a credential has no session")

	w.passes(identity.ProjectOf(ctx).Ways.Times.RecentSeconds * 1000)
	assert.True(t, here(call))
	w.passes(1)
	assert.False(t, here(call))
}

func TestFromBefore(t *testing.T) {
	t.Parallel()
	const verified = profileStart
	proved := func(atMs int64) func(*identity.Identifier) {
		return func(i *identity.Identifier) { i.ProvedAtMs = atMs }
	}
	added := func(atMs int64) func(*identity.Identifier) {
		return func(i *identity.Identifier) { i.AddedAtMs, i.ProvedAtMs = atMs, 0 }
	}
	offeredBy := func(tenantID string) func(*identity.Identifier) {
		return func(i *identity.Identifier) { i.OfferedByTenantID = tenantID }
	}
	const address = "alice@acme.example"
	for name, tt := range map[string]struct {
		row    identity.Identifier
		nobody bool
		before bool
	}{
		"proved before":                       {row: profileEmail(address, proved(verified-1)), before: true},
		"proved at the same moment":           {row: profileEmail(address, proved(verified))},
		"proved since":                        {row: profileEmail(address, proved(verified+1))},
		"on nobody's domain":                  {row: profileEmail(address), nobody: true},
		"given by the company":                {row: profileEmail(address, offeredBy("acme"))},
		"given by the company from before it": {row: profileEmail(address, offeredBy("beta")), before: true},
		"never proved, and there before":      {row: profileEmail(address, added(verified-1)), before: true},
		"never proved, and added since":       {row: profileEmail(address, added(verified))},
		"suspended":                           {row: profileEmail(address, profileState(identity.IdentifierSuspended)), before: true},
		"offered":                             {row: profileEmail(address, profileState(identity.IdentifierOffered))},
		"taken back":                          {row: profileEmail(address, profileState(identity.IdentifierTakenBack))},
		"a number":                            {row: profilePhone("+15550101")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tenantID := "acme"
			if tt.nobody {
				tenantID = ""
			}
			assert.Equal(t, tt.before, fromBefore(tt.row, tenantID, verified))
		})
	}

	t.Run("a domain that was lost and verified again counts from the last time", func(t *testing.T) {
		t.Parallel()
		row := profileEmail(address, proved(verified+profileDay))
		assert.False(t, fromBefore(row, "acme", verified))
		assert.True(t, fromBefore(row, "acme", verified+2*profileDay))
	})
}

func TestChangeIdentifier(t *testing.T) {
	t.Parallel()
	w, ctx := newIdentifiersWorld(t)
	alice := w.person(ctx, t, identity.User{}, profileEmail("alice@example.com"))
	phone := w.gives(ctx, t, alice, profilePhone("+15550101"))
	change := func(c Changes) error {
		_, err := heldIn(ctx, w.heldWorld, alice, func(ctx context.Context) (struct{}, error) {
			row, err := w.s.d.Identifiers.ByID(ctx, alice, phone)
			if err != nil {
				return struct{}{}, err
			}
			return struct{}{}, w.s.changeIdentifier(ctx, identity.User{ID: alice}, *row, c)
		})
		return err
	}

	all := Changes{Main: new(true), Findable: new(true), Use: new(identity.ForSignIn)}
	require.NoError(t, change(all))
	is := w.names(ctx, t, alice)["+15550101"]
	assert.True(t, is.IsMain)
	assert.True(t, is.Findable)
	assert.Equal(t, []string{eventUpdated}, w.events.of(alice), "one change is one event")
	require.NoError(t, change(all))
	assert.Equal(t, is, w.names(ctx, t, alice)["+15550101"])
	assert.Equal(t, []string{eventUpdated}, w.events.of(alice))

	w.policy.RecoveryAddresses = false
	err := change(Changes{Use: new(identity.ForRecovery)})
	requireProfileRefusal(t, err, connect.CodeFailedPrecondition, refusal.IdentifierChangeInvalid)
	require.NoError(t, change(Changes{Findable: new(false)}))
	assert.False(t, w.names(ctx, t, alice)["+15550101"].Findable)
}
