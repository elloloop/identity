package apps

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// decideBench is Alice of newInsideDoor before the page that asks about an app's request.
type decideBench struct {
	*requestBench
	acme    string
	alice   insideHuman
	place   insidePlace
	sid     string
	editors string
}

// newDecideBench returns the service, and the context of a call of Alice's.
func newDecideBench(t *testing.T, change ...func(*pgxpool.Config)) (*decideBench, context.Context) {
	t.Helper()
	d, ctx := newInsideDoor(t, change...)
	b := &decideBench{
		requestBench: requestServed(t, d.insideBench),
		acme:         d.acme, alice: d.alice, place: d.place, sid: d.sid, editors: d.editors,
	}
	return b, b.calls(ctx, b.alice, b.sid)
}

// fay is the call of somebody who has an account and no place at Acme.
func (b *decideBench) fay(ctx context.Context, t *testing.T) context.Context {
	t.Helper()
	fay := b.person(ctx, t, "fay")
	return b.calls(ctx, fay, b.session(ctx, t, fay, fay.home))
}

// decideOwners has an app open for the owners of its company alone, and Alice is none.
func decideOwners(app *Registered) {
	app.Lines = []identity.AppAccess{{WhoKind: WhoRole, Who: identity.RoleOwner, AppRole: "Admin"}}
}

// decideAgreeing has an app ask everybody to agree to what it reads.
func decideAgreeing(app *Registered) { app.Client.RequireConsent = true }

// decideMaxAge has an app ask for a sign-in that is no older than this.
func decideMaxAge(seconds int64) func(*store.OIDCRequest) {
	return func(row *store.OIDCRequest) { row.MaxAgeSec = seconds }
}

// decideManaged says of everybody that somebody else keeps their account.
type decideManaged struct{ Visitors }

func (m decideManaged) Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error) {
	v, err := m.Visitors.Visitor(ctx, sid, tenantID, network)
	v.ManagedChild = true
	return v, err
}

func TestAuthorization(t *testing.T) {
	t.Parallel()

	// told is what the page shows of a request to somebody the app's owner knows.
	told := func(row store.OIDCRequest, tenantID string, o identity.Opening) Shown {
		return Shown{
			RequestID: row.ID, Revision: 1, ClientID: row.ClientID, ExpiresAtMs: insideAt + 10*insideMinute,
			ClientName: "Wiki", TenantID: tenantID, Scopes: []string{ScopeOpenID}, Opening: o,
		}
	}
	// untold is what it shows to a stranger.
	untold := func(row store.OIDCRequest) Shown {
		return Shown{
			RequestID: row.ID, Revision: 1, ClientID: row.ClientID, ExpiresAtMs: insideAt + 10*insideMinute,
			Opening: identity.Opening{Door: door.NotAMember},
		}
	}
	// shows reads the page of a request, without the steps that are missing, which come beside it.
	shows := func(ctx context.Context, t *testing.T, b *decideBench, row store.OIDCRequest) (Shown, identity.Missing) {
		t.Helper()
		shown, err := b.Authorization(ctx, row.ID)
		require.NoError(t, err)
		missing := shown.Opening.Missing
		shown.Opening.Missing = nil
		return shown, missing
	}

	t.Run("a member who may open it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		shown, missing := shows(ctx, t, b, row)
		assert.Empty(t, missing)
		assert.Equal(t, told(row, b.acme, identity.Opening{
			MayOpen: true, Fits: true, AppRole: "Viewer", Address: "alice@acme.example",
			ExpiresAtMs: insideAt + insideHour,
		}), shown)
		assert.Equal(t, row, b.stands(ctx, t, row.ID), "reading decides nothing")
		assert.Empty(t, b.lines(ctx, t, "app_refused"))
	})

	t.Run("a member whom no line fits is told the name", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme, decideOwners))
		shown, missing := shows(ctx, t, b, row)
		assert.Empty(t, missing)
		assert.Equal(t, "Wiki", shown.ClientName)
		assert.Equal(t, b.acme, shown.TenantID)
		assert.Empty(t, shown.Opening.Door)
		assert.Empty(t, shown.Opening.AppRole)
		assert.False(t, shown.Opening.Fits)
		assert.False(t, shown.Opening.MayOpen)
		assert.Len(t, b.lines(ctx, t, "app_refused"), 1)
	})

	t.Run("a stranger is told neither the name nor the company", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme, decideAgreeing))
		shown, err := b.Authorization(b.fay(ctx, t), row.ID)
		require.NoError(t, err)
		assert.Equal(t, untold(row), shown)

		b.exec(ctx, t, `UPDATE tenants SET status = 'suspended' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, b.acme)
		shown, err = b.Authorization(ctx, row.ID)
		require.NoError(t, err)
		assert.Equal(t, untold(row), shown, "nobody belongs to a company that is suspended")
	})

	t.Run("a member whose place is paused hears why", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		require.NoError(t, b.pauses(ctx, b.place))
		shown, missing := shows(ctx, t, b, row)
		assert.Empty(t, missing)
		assert.Equal(t, told(row, b.acme, identity.Opening{Door: door.AddressGone}), shown)
	})

	t.Run("a step that is missing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		b.passkey(ctx, t, b.alice.id)
		b.rule(ctx, t, b.acme, mineTwoSteps)
		shown, missing := shows(ctx, t, b, b.asks(ctx, t, b.app(ctx, t, b.acme)))
		assert.Equal(t, door.MoreProofNeeded, shown.Opening.Door)
		assert.Equal(t, "Wiki", shown.ClientName)
		assert.True(t, shown.Opening.Fits)
		assert.False(t, shown.Opening.MayOpen)
		require.Len(t, missing, 1)
		assert.Contains(t, missing[0], identity.Need{Way: identity.WayPasskey})
		assert.Empty(t, b.lines(ctx, t, "app_refused"), "a step to go is no refusal")
	})

	t.Run("an app of the project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, ""))
		shown, missing := shows(ctx, t, b, row)
		assert.Empty(t, missing)
		assert.Equal(t, told(row, "", identity.Opening{
			MayOpen: true, Fits: true, AppRole: "Viewer", Address: "alice@example.com", ExpiresAtMs: insideAt + insideHour,
		}), shown)
	})

	t.Run("what an app reads is agreed to once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme, decideAgreeing)
		first := b.asks(ctx, t, app)
		shown, _ := shows(ctx, t, b, first)
		assert.True(t, shown.Consent)
		b.agrees(ctx, t, first)
		shown, _ = shows(ctx, t, b, b.asks(ctx, t, app))
		assert.False(t, shown.Consent)
	})

	t.Run("a refusal that cannot be written down shows nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme, decideOwners))
		b.events.fault = errInside
		shown, err := b.Authorization(ctx, row.ID)
		require.ErrorIs(t, err, errInside)
		assert.Empty(t, shown)
	})

	t.Run("a project that opens no apps any more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		b.settings.provider.On = false
		shown, err := b.Authorization(ctx, row.ID)
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		assert.Empty(t, shown)
	})
}

func TestPending(t *testing.T) {
	t.Parallel()
	b, ctx := newRequestBench(t)
	app := b.app(ctx, t, "")
	waiting := b.asks(ctx, t, app)

	// over wants nothing but the one answer to a request that nobody can decide.
	over := func(ctx context.Context, t *testing.T, id string) {
		t.Helper()
		row, stands, err := b.pending(ctx, id)
		insideRefused(t, err, connect.CodeNotFound, refusal.AppRequestUnknown)
		assert.Nil(t, row)
		assert.Nil(t, stands)
	}

	t.Run("one that waits comes with its app", func(t *testing.T) {
		t.Parallel()
		row, stands, err := b.pending(ctx, waiting.ID)
		require.NoError(t, err)
		assert.Equal(t, &waiting, row)
		require.NotNil(t, stands)
		assert.Equal(t, app.Client.ID, stands.Client.ID)
		assert.Len(t, stands.Lines, 1)
	})

	for name, change := range map[string]func(*store.OIDCRequest){
		"approved":             func(row *store.OIDCRequest) { row.Status = store.RequestApproved },
		"denied":               func(row *store.OIDCRequest) { row.Status = store.RequestDenied },
		"taken back":           func(row *store.OIDCRequest) { row.RevokedAtMs = insideAt },
		"run out at this time": func(row *store.OIDCRequest) { row.ExpiresAtMs = insideAt },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			over(ctx, t, b.asks(ctx, t, app, change).ID)
		})
	}
	for name, id := range map[string]string{
		"no id":                     "",
		"an id of another form":     "one",
		"an id with a digit more":   waiting.ID + "0",
		"an id nobody was given":    strings.Repeat("a", 32),
		"an id with a line end":     waiting.ID[1:] + "\n",
		"an id in the wrong script": strings.Repeat("ä", 16),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			over(ctx, t, id)
		})
	}

	t.Run("one of another project", func(t *testing.T) {
		t.Parallel()
		over(storetest.Project(t, b.db), t, waiting.ID)
	})

	t.Run("the app is not as it was, or switched off", func(t *testing.T) {
		t.Parallel()
		changed := b.app(ctx, t, "")
		before := b.asks(ctx, t, changed)
		changed.Client.Name = "Handbook"
		written, err := b.d.Clients.Change(ctx, changed.Client, 1)
		require.NoError(t, err)
		require.True(t, written)
		off := b.asks(ctx, t, b.app(ctx, t, "", func(app *Registered) { app.Client.Disabled = true }))

		for _, id := range []string{before.ID, off.ID} {
			row, stands, err := b.pending(ctx, id)
			insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppRequestChanged)
			assert.Nil(t, row)
			assert.Nil(t, stands)
		}
	})

	t.Run("one that cannot be read is a fault, and not over", func(t *testing.T) {
		t.Parallel()
		_, _, err := b.pending(requestStopped(ctx), waiting.ID)
		require.ErrorContains(t, err, "reading the request of an app")
	})
}

func TestIsRequestID(t *testing.T) {
	t.Parallel()
	assert.True(t, isRequestID(identity.NewID()))
	assert.True(t, isRequestID("0123456789abcdef0123456789abcdef"))
	for _, id := range []string{
		"", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0", "0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdefg123456789abcdef", "0123456789abcdef 123456789abcdef",
	} {
		assert.False(t, isRequestID(id), strconv.Quote(id))
	}
}

func TestJudge(t *testing.T) {
	t.Parallel()

	// tooOld wants the refusal of a sign-in that would do if it were newer, with the steps that make it so.
	tooOld := func(t *testing.T, b *decideBench, err error) {
		t.Helper()
		refused := insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProofTooOld)
		require.Len(t, refused.Missing, 1)
		assert.Contains(t, refused.Missing[0], identity.Need{Way: identity.WayEmailCode, IdentifierID: b.place.address})
	}

	t.Run("it is open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		j, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.NoError(t, err)
		assert.True(t, j.Opened.MayOpen)
		assert.Equal(t, WhoEveryone, j.Opened.Line.WhoKind)
		assert.Equal(t, b.alice.id, j.Visitor.UserID)
		assert.Equal(t, insideAt-12*insideHour, j.SinceMs)
	})

	t.Run("a sign-in that is too old for the project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		b.later(12 * insideHour)
		_, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.NoError(t, err, "it is just young enough")
		b.later(1)
		_, err = b.judges(ctx, t, app, b.asks(ctx, t, app))
		tooOld(t, b, err)
	})

	t.Run("a sign-in that is too old for what the app asked", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		b.later(insideMinute + 1)
		_, err := b.judges(ctx, t, app, b.asks(ctx, t, app, decideMaxAge(60)))
		tooOld(t, b, err)
		_, err = b.judges(ctx, t, app, b.asks(ctx, t, app, decideMaxAge(61)))
		require.NoError(t, err)

		now := b.asks(ctx, t, app, decideMaxAge(0))
		_, err = b.judges(ctx, t, app, now)
		tooOld(t, b, err)
		b.later(insideMinute)
		b.proves(ctx, t, b.sid, identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: b.place.address})
		b.later(insideMinute)
		j, err := b.judges(ctx, t, app, now)
		require.NoError(t, err, "one made after the request does, however long the page is read")
		assert.True(t, j.Opened.MayOpen)
	})

	t.Run("a sign-in that is too old for the app itself is a step to go", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme, func(app *Registered) { app.App.FreshSeconds = 300 })
		b.later(10 * insideMinute)
		j, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.NoError(t, err)
		assert.Empty(t, j.Opened.Door)
		assert.True(t, j.Opened.Fits)
		assert.False(t, j.Opened.MayOpen)
		assert.NotEmpty(t, j.Opened.Missing)
	})

	t.Run("a stranger, however old their sign-in is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app, fay := b.app(ctx, t, b.acme), b.fay(ctx, t)
		for range 2 {
			j, err := b.judges(fay, t, app, b.asks(ctx, t, app))
			require.NoError(t, err)
			assert.Equal(t, Opened{Opening: identity.Opening{Door: door.NotAMember}}, j.Opened)
			b.later(insideDay)
		}
	})

	t.Run("a session that opens only some companies", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app, ofProject := b.app(ctx, t, b.acme), b.app(ctx, t, "")
		places := &minePlaces{places: []identity.Place{{TenantID: b.company(ctx, t, "Beta", "beta.example"), Name: "Beta"}}}
		b.d.Sessions = places
		caller := identity.CallerOf(ctx)
		caller.Claims.Opens = identity.OpensTenants
		ctx = identity.WithCaller(ctx, caller)

		j, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.NoError(t, err)
		assert.Equal(t, Opened{Opening: identity.Opening{Door: door.NotAMember}}, j.Opened)
		j, err = b.judges(ctx, t, ofProject, b.asks(ctx, t, ofProject))
		require.NoError(t, err)
		assert.True(t, j.Opened.MayOpen)

		places.places = append(places.places, identity.Place{TenantID: b.acme, Name: "Acme"})
		j, err = b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.NoError(t, err)
		assert.True(t, j.Opened.MayOpen)

		places.fault = errInside
		_, err = b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.ErrorIs(t, err, errInside)
	})

	for _, tc := range []struct {
		name   string
		change func(b *decideBench, claims *identity.Claims)
	}{
		{"a child by their token", func(_ *decideBench, claims *identity.Claims) { claims.Kind = identity.ClaimChild }},
		{"a child by their account", func(b *decideBench, _ *identity.Claims) {
			b.d.People = minePeople{kind: identity.ClaimChild}
		}},
		{"a child whom a grown-up keeps", func(b *decideBench, _ *identity.Claims) {
			b.d.Visitors = decideManaged{b.d.Visitors}
		}},
		{"a program", func(_ *decideBench, claims *identity.Claims) { claims.Kind = identity.ClaimNonHuman }},
		{"an account without a person yet", func(_ *decideBench, claims *identity.Claims) { claims.Kind = identity.ClaimAnonymous }},
		{"an owner who came in past the rule", func(_ *decideBench, claims *identity.Claims) { claims.BreakGlass = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newDecideBench(t)
			caller := identity.CallerOf(ctx)
			tc.change(b, &caller.Claims)
			ctx = identity.WithCaller(ctx, caller)
			for _, tenantID := range []string{b.acme, ""} {
				app := b.app(ctx, t, tenantID)
				j, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
				insideRefused(t, err, connect.CodePermissionDenied, refusal.AppPersonOnly)
				assert.Empty(t, j)
			}
		})
	}

	t.Run("a session of a company at an app of the project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, "")
		atWork := b.calls(ctx, b.alice, b.session(ctx, t, b.alice, b.place.address))
		j, err := b.judges(atWork, t, app, b.asks(ctx, t, app))
		require.NoError(t, err)
		assert.Equal(t, door.MoreProofNeeded, j.Opened.Door)
		assert.False(t, j.Opened.MayOpen)
		assert.NotEmpty(t, j.Opened.Missing)
	})

	t.Run("a session that is over, and a door that cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		b.looks.fault = errInside
		_, err := b.judges(ctx, t, app, b.asks(ctx, t, app))
		require.ErrorIs(t, err, errInside)
		b.looks.fault = nil
		b.signsOut(ctx, t, b.sid)
		_, err = b.judges(ctx, t, app, b.asks(ctx, t, app))
		insideRefused(t, err, connect.CodeUnauthenticated, refusal.SessionOver)
	})
}

func TestSinceOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		maxAge, askedAt int64
		want            int64
	}{
		{"the app named none", -1, insideAt - insideMinute, insideAt - insideHour},
		{"one shorter than the project's", 60, insideAt - insideMinute, insideAt - insideMinute},
		{"one longer than the project's", 2 * 3600, insideAt - insideMinute, insideAt - insideHour},
		{"a sign-in of now is one made after the request", 0, insideAt - insideMinute, insideAt - insideMinute},
		{"a request older than the project's", 0, insideAt - 2*insideHour, insideAt - insideHour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			row := &store.OIDCRequest{MaxAgeSec: tc.maxAge, CreatedAtMs: tc.askedAt}
			assert.Equal(t, tc.want, sinceOf(row, Provider{SignInMaxAgeSeconds: 3600}, insideAt))
		})
	}
}

func TestScopesOf(t *testing.T) {
	t.Parallel()
	row := &store.OIDCRequest{Scopes: []string{ScopeOpenID, ScopeEmail}}
	assert.Equal(t, []string{ScopeOpenID, ScopeEmail}, scopesOf(row, &Registered{App: identity.App{Kind: KindOIDC}}))
	assert.Equal(t, []string{ScopeOpenID}, scopesOf(&store.OIDCRequest{}, &Registered{App: identity.App{Kind: KindSAML}}))
}

func TestConsentNeeded(t *testing.T) {
	t.Parallel()

	saml := requestSAML(NameIDAccount)
	both := []string{ScopeOpenID, ScopeProfile}
	for _, tc := range []struct {
		name   string
		app    []func(*Registered)
		scopes []string
		force  bool
		// agreed is what the person agreed to before, when the app was at its first revision.
		agreed []string
		want   bool
	}{
		{name: "an app that asks for none"},
		{name: "the request asks for one", force: true, want: true},
		{name: "the request asks again", app: []func(*Registered){decideAgreeing}, force: true, agreed: both, want: true},
		{name: "nobody agreed before", app: []func(*Registered){decideAgreeing}, want: true},
		{name: "agreed to before", app: []func(*Registered){decideAgreeing}, agreed: []string{ScopeOpenID}},
		{name: "agreed to more before", app: []func(*Registered){decideAgreeing}, agreed: both},
		{
			name: "the app changed since", want: true, agreed: []string{ScopeOpenID},
			app: []func(*Registered){decideAgreeing, func(app *Registered) { app.Client.Revision = 2 }},
		},
		{name: "one scope more", app: []func(*Registered){decideAgreeing}, scopes: both, agreed: []string{ScopeOpenID}, want: true},
		{name: "an app that speaks SAML", app: []func(*Registered){saml}, force: true},
		{name: "one that speaks SAML and asks", app: []func(*Registered){saml, decideAgreeing}, want: true},
		{name: "one that speaks SAML, agreed to before", app: []func(*Registered){saml, decideAgreeing}, agreed: []string{ScopeOpenID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRequestBench(t)
			alice, app := b.person(ctx, t, "alice"), b.app(ctx, t, "", tc.app...)
			row := &store.OIDCRequest{ClientID: app.Client.ID, Scopes: []string{ScopeOpenID}, ForceConsent: tc.force}
			if tc.scopes != nil {
				row.Scopes = tc.scopes
			}
			if tc.agreed != nil {
				require.NoError(t, b.d.Consents.Put(ctx, store.OIDCConsent{
					ProjectID: identity.ProjectOf(ctx).ID, UserID: alice.id, ClientID: app.Client.ID, ClientRevision: 1,
					Scopes: tc.agreed, GrantedAtMs: insideAt - 1,
				}))
			}
			needed, err := b.consentNeeded(ctx, alice.id, row, &app)
			require.NoError(t, err)
			assert.Equal(t, tc.want, needed)
		})
	}

	t.Run("nobody agrees for another, and what cannot be read is a fault", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRequestBench(t)
		alice, fay, app := b.person(ctx, t, "alice"), b.person(ctx, t, "fay"), b.app(ctx, t, "", decideAgreeing)
		row := &store.OIDCRequest{ClientID: app.Client.ID, Scopes: []string{ScopeOpenID}}
		require.NoError(t, b.d.Consents.Put(ctx, store.OIDCConsent{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: fay.id, ClientID: app.Client.ID, ClientRevision: 1,
			Scopes: row.Scopes, GrantedAtMs: insideAt - 1,
		}))
		needed, err := b.consentNeeded(ctx, alice.id, row, &app)
		require.NoError(t, err)
		assert.True(t, needed)
		_, err = b.consentNeeded(requestStopped(ctx), alice.id, row, &app)
		require.ErrorContains(t, err, "reading what somebody agreed to")
	})
}

func TestCovers(t *testing.T) {
	t.Parallel()
	kept := &store.OIDCConsent{ClientRevision: 3, Scopes: []string{ScopeOpenID, ScopeEmail}}
	for _, tc := range []struct {
		name     string
		kept     *store.OIDCConsent
		revision int64
		scopes   []string
		want     bool
	}{
		{"nothing was agreed to", nil, 3, []string{ScopeOpenID}, false},
		{"the same", kept, 3, []string{ScopeEmail, ScopeOpenID}, true},
		{"fewer", kept, 3, []string{ScopeOpenID}, true},
		{"one more", kept, 3, []string{ScopeOpenID, ScopeEmail, ScopeProfile}, false},
		{"the app at an older revision", kept, 4, []string{ScopeOpenID}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, covers(tc.kept, tc.revision, tc.scopes))
		})
	}
}

func TestDecide(t *testing.T) {
	t.Parallel()

	// refuses wants that neither a yes nor a no does anything, and that there is no address to go to.
	refuses := func(ctx context.Context, t *testing.T, b *decideBench, row store.OIDCRequest, code connect.Code, reason refusal.Reason) identity.Missing {
		t.Helper()
		var missing identity.Missing
		for _, approve := range []bool{true, false} {
			next, err := b.Decide(ctx, row.ID, row.Revision, approve)
			missing = insideRefused(t, err, code, reason).Missing
			assert.Empty(t, next)
		}
		assert.Zero(t, b.live(ctx, t, Registered{Client: store.OIDCClient{ID: row.ClientID}}))
		return missing
	}

	t.Run("yes goes back with a code", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		next, err := b.Decide(ctx, row.ID, 1, true)
		require.NoError(t, err)

		address, query := requestGoes(t, next)
		code := query.Get("code")
		assert.Equal(t, requestBack, address)
		assert.Equal(t, url.Values{"code": {code}, "iss": {requestIssuer}, "state": {requestState}}, query)
		assert.True(t, drawn(code, codePrefix), "a code that can be traded")

		kept := b.stands(ctx, t, row.ID)
		assert.NotEmpty(t, kept.AppSessionID)
		want := row
		want.Status, want.UserID, want.SessionID, want.Revision = store.RequestApproved, b.alice.id, b.sid, 2
		want.AMR, want.AuthTimeSec, want.DecidedAtMs = []string{"otp"}, insideAt/1000, insideAt
		want.CodeHash, want.CodeExpiresAtMs = digest(code), insideAt+codeLastsMs
		want.AppSessionID, want.RetainUntilMs, want.RequesterDigest = kept.AppSessionID, insideAt+insideHour, ""
		assert.Equal(t, want, kept)
		assert.Equal(t, 1, b.live(ctx, t, app))
	})

	t.Run("no goes back with the word for it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		next, err := b.Decide(ctx, row.ID, 1, false)
		require.NoError(t, err)

		address, query := requestGoes(t, next)
		assert.Equal(t, requestBack, address)
		assert.Equal(t, url.Values{
			"error": {"access_denied"}, "error_description": {"the human declined"},
			"iss": {requestIssuer}, "state": {requestState},
		}, query)

		want := row
		want.Status, want.UserID, want.SessionID, want.Revision = store.RequestDenied, b.alice.id, b.sid, 2
		want.DecidedAtMs, want.RequesterDigest = insideAt, ""
		assert.Equal(t, want, b.stands(ctx, t, row.ID))
		assert.Zero(t, b.live(ctx, t, app))
		assert.Empty(t, b.lines(ctx, t, "app_opened"))
	})

	t.Run("an app that is not open to somebody never hears that they came", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		asked := b.asks(ctx, t, b.app(ctx, t, b.acme))
		forOwners := b.asks(ctx, t, b.app(ctx, t, b.acme, decideOwners))
		assert.Empty(t, refuses(b.fay(ctx, t), t, b, asked, connect.CodePermissionDenied, refusal.AppNotOpened))
		assert.Empty(t, refuses(ctx, t, b, forOwners, connect.CodePermissionDenied, refusal.AppNotOpened))
		assert.Len(t, b.lines(ctx, t, "app_refused"), 2)

		b.passkey(ctx, t, b.alice.id)
		b.rule(ctx, t, b.acme, mineTwoSteps)
		missing := refuses(ctx, t, b, asked, connect.CodePermissionDenied, refusal.AppNotOpened)
		require.Len(t, missing, 1)
		assert.Contains(t, missing[0], identity.Need{Way: identity.WayPasskey})
		assert.Len(t, b.lines(ctx, t, "app_refused"), 2, "a step to go is no refusal")
		for _, row := range []store.OIDCRequest{asked, forOwners} {
			assert.Equal(t, store.RequestPending, b.stands(ctx, t, row.ID).Status)
		}
	})

	t.Run("a sign-in that is too old decides nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		b.later(insideMinute)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme), decideMaxAge(0))
		assert.NotEmpty(t, refuses(ctx, t, b, row, connect.CodeFailedPrecondition, refusal.AppProofTooOld))
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
	})

	t.Run("a request is decided once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		for _, approve := range []bool{true, false} {
			row := b.asks(ctx, t, app)
			_, err := b.Decide(ctx, row.ID, 1, approve)
			require.NoError(t, err)
			decided := b.stands(ctx, t, row.ID)
			for _, again := range []bool{true, false} {
				next, err := b.Decide(ctx, row.ID, decided.Revision, again)
				insideRefused(t, err, connect.CodeNotFound, refusal.AppRequestUnknown)
				assert.Empty(t, next)
			}
			assert.Equal(t, decided, b.stands(ctx, t, row.ID))
		}
		assert.Equal(t, 1, b.live(ctx, t, app))
	})

	t.Run("a request that is not as it was read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		for _, was := range []int64{0, 2} {
			other := row
			other.Revision = was
			refuses(ctx, t, b, other, connect.CodeAborted, refusal.AppRequestChanged)
		}
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
	})

	t.Run("an account that was closed a moment ago decides nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		b.d.People = minePeople{kind: identity.ClaimPerson} // as it was read before
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		b.exec(ctx, t, `UPDATE users SET status = 'deactivated' WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, b.alice.id)
		refuses(ctx, t, b, row, connect.CodePermissionDenied, refusal.AppNotOpened)
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
	})

	t.Run("a yes and a no at the same moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t, insideMost(4))
		app := b.app(ctx, t, b.acme)
		for range 5 {
			row, before := b.asks(ctx, t, app), b.live(ctx, t, app)
			var yes, no error
			insideAtOnce(
				func() { _, yes = b.Decide(ctx, row.ID, 1, true) },
				func() { _, no = b.Decide(ctx, row.ID, 1, false) },
			)
			require.NotEqual(t, yes == nil, no == nil, "one of the two decides: %v, %v", yes, no)
			var second *identity.Refusal
			require.ErrorAs(t, errors.Join(yes, no), &second)
			assert.Contains(t, []connect.Code{connect.CodeNotFound, connect.CodeAborted}, second.Code)

			kept := b.stands(ctx, t, row.ID)
			assert.Equal(t, int64(2), kept.Revision)
			if yes == nil {
				assert.Equal(t, store.RequestApproved, kept.Status)
				assert.Equal(t, 1, b.live(ctx, t, app))
			} else {
				assert.Equal(t, store.RequestDenied, kept.Status)
				assert.Equal(t, before, b.live(ctx, t, app))
			}
		}
	})

	t.Run("a project that opens no apps any more, and one without an origin", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme))
		b.d.Origins = tokensOrigin{}
		for _, approve := range []bool{true, false} {
			next, err := b.Decide(ctx, row.ID, 1, approve)
			require.ErrorIs(t, err, errNoOrigin)
			assert.Empty(t, next)
		}
		b.settings.provider.On = false
		refuses(ctx, t, b, row, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
	})
}

func TestNoteRefused(t *testing.T) {
	t.Parallel()
	stranger := identity.Opening{Door: door.NotAMember}
	step := identity.Missing{{{Way: identity.WayPasskey}}}

	t.Run("where no line fits, in the list of the company", func(t *testing.T) {
		t.Parallel()
		for name, o := range map[string]identity.Opening{
			"and nothing else is missing": {},
			"and a step is missing too":   {Door: door.MoreProofNeeded, Missing: step},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b, ctx := newDecideBench(t)
				app := b.app(ctx, t, b.acme)
				row := b.asks(ctx, t, app)
				require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, o))

				lines := b.lines(ctx, t, "app_refused")
				require.Len(t, lines, 1)
				assert.Equal(t, b.acme, lines[0].TenantID)
				assert.Equal(t, b.alice.id, lines[0].Actor)
				assert.Equal(t, app.Client.ID, lines[0].Target)
				assert.False(t, lines[0].Success)
				assert.Equal(t, map[string]string{"reason": "no_line"}, insideSays(t, lines[0]))
				assert.Equal(t, 1, b.logged("app refused"))
				assert.InDelta(t, 1, b.counted(meteringRefused)["client_id="+app.Client.ID+",reason=no_line"], 0)
			})
		}
	})

	t.Run("a stranger is in the project's list, and not in the company's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app, fay := b.app(ctx, t, b.acme), b.person(ctx, t, "fay")
		row := b.asks(ctx, t, app)
		require.NoError(t, b.noteRefused(ctx, &row, &app, fay.id, stranger))
		lines := b.lines(ctx, t, "app_refused")
		require.Len(t, lines, 1)
		assert.Empty(t, lines[0].TenantID)
		assert.Equal(t, fay.id, lines[0].Actor)
		assert.Equal(t, map[string]string{"reason": door.NotAMember, "tenant_id": b.acme}, insideSays(t, lines[0]))
	})

	t.Run("a place that is paused is the company's to know", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, identity.Opening{Door: door.AddressGone}))
		lines := b.lines(ctx, t, "app_refused")
		require.Len(t, lines, 1)
		assert.Equal(t, b.acme, lines[0].TenantID)
		assert.Equal(t, map[string]string{"reason": door.AddressGone}, insideSays(t, lines[0]))
	})

	t.Run("a step to go, and an app that opens, are no refusal", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		for _, o := range []identity.Opening{
			{MayOpen: true, Fits: true},
			{Fits: true, Door: door.MoreProofNeeded, Missing: step},
			{Fits: true, Missing: step},
		} {
			require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, o))
		}
		assert.Empty(t, b.lines(ctx, t, "app_refused"))
		assert.Empty(t, b.stands(ctx, t, row.ID).RefusedTo)
		assert.Zero(t, b.logged("app refused"))
	})

	t.Run("a page that is read twice writes once, and another account its own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app, fay := b.app(ctx, t, b.acme), b.person(ctx, t, "fay")
		row := b.asks(ctx, t, app)
		for range 2 {
			require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, identity.Opening{}))
		}
		assert.Len(t, b.lines(ctx, t, "app_refused"), 1)
		require.NoError(t, b.noteRefused(ctx, &row, &app, fay.id, stranger))
		assert.Len(t, b.lines(ctx, t, "app_refused"), 2)
		again := b.asks(ctx, t, app)
		require.NoError(t, b.noteRefused(ctx, &again, &app, fay.id, stranger))
		assert.Len(t, b.lines(ctx, t, "app_refused"), 3, "another request is another try")
		assert.Equal(t, 3, b.logged("app refused"))
	})

	t.Run("an app of the project", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, "")
		row := b.asks(ctx, t, app)
		require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, identity.Opening{}))
		lines := b.lines(ctx, t, "app_refused")
		require.Len(t, lines, 1)
		assert.Empty(t, lines[0].TenantID)
		assert.Equal(t, map[string]string{"reason": "no_line"}, insideSays(t, lines[0]))
	})

	t.Run("what could not be written is written the next time", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		b.events.fault = errInside
		require.ErrorIs(t, b.noteRefused(ctx, &row, &app, b.alice.id, identity.Opening{}), errInside)
		assert.Zero(t, b.logged("app refused"))
		b.events.fault = nil
		require.NoError(t, b.noteRefused(ctx, &row, &app, b.alice.id, identity.Opening{}))
		assert.Len(t, b.lines(ctx, t, "app_refused"), 1)
	})
}

func TestApprove(t *testing.T) {
	t.Parallel()

	// undone wants a request that is as it was, and nobody inside its app.
	undone := func(ctx context.Context, t *testing.T, b *decideBench, app Registered, row store.OIDCRequest) {
		t.Helper()
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
		assert.Zero(t, b.live(ctx, t, app))
		assert.Empty(t, b.lines(ctx, t, "app_opened"))
		assert.Empty(t, b.sessions.used)
	}

	t.Run("the code trades once, for the one app session", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		b.d.Signer, b.d.People = jwttest.NewSigner(t, "key-1"), &ownersPeople{users: store.NewUsers(b.db)}
		app := b.app(ctx, t, b.acme)
		code := b.agrees(ctx, t, b.asks(ctx, t, app))
		assert.Equal(t, 1, b.live(ctx, t, app))
		lines := b.lines(ctx, t, "app_opened")
		require.Len(t, lines, 1)
		assert.Equal(t, b.acme, lines[0].TenantID)
		assert.Equal(t, app.Client.Name, insideSays(t, lines[0])["app_name"])

		issued, err := b.Redeem(ctx, &app, code, requestBack, tokensVerifier)
		require.NoError(t, err)
		assert.NotEmpty(t, issued.IDToken)
		assert.Equal(t, 1, b.live(ctx, t, app))

		issued, err = b.Redeem(ctx, &app, code, requestBack, tokensVerifier)
		insideRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		assert.Empty(t, issued)
		assert.Zero(t, b.live(ctx, t, app), "somebody else may hold a code that comes twice")
	})

	t.Run("a code never outlives its request", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		row := b.asks(ctx, t, b.app(ctx, t, b.acme), func(row *store.OIDCRequest) { row.ExpiresAtMs = b.now() + 10_000 })
		b.agrees(ctx, t, row)
		assert.Equal(t, insideAt+10_000, b.stands(ctx, t, row.ID).CodeExpiresAtMs)
	})

	t.Run("the person is removed at the same moment", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t, insideMost(4))
		b.d.Signer, b.d.People = jwttest.NewSigner(t, "key-1"), &ownersPeople{users: store.NewUsers(b.db)}
		app := b.app(ctx, t, b.acme)
		for i := range 5 {
			name := "fay" + strconv.Itoa(i)
			fay := b.person(ctx, t, name)
			place := b.joins(ctx, t, fay, b.acme, identity.RoleMember, name+"@acme.example")
			row, theirs := b.asks(ctx, t, app), b.calls(ctx, fay, b.session(ctx, t, fay, place.address))

			var next string
			var refused, fault error
			insideAtOnce(
				func() { next, refused = b.Decide(theirs, row.ID, 1, true) },
				func() {
					fault = b.db.InTx(ctx, func(ctx context.Context) error {
						if err := b.pauses(ctx, place); err != nil {
							return err
						}
						_, err := b.End(ctx, identity.Which{TenantID: b.acme, UserID: fay.id}, EndedPaused)
						return err
					})
				},
			)
			require.NoError(t, fault)
			assert.Zero(t, b.live(ctx, t, app), "nobody is inside who was put out")
			if refused != nil {
				insideRefused(t, refused, connect.CodePermissionDenied, refusal.AppNotOpened)
				assert.Empty(t, next)
				continue
			}
			_, query := requestGoes(t, next)
			_, err := b.Redeem(ctx, &app, query.Get("code"), requestBack, tokensVerifier)
			insideRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		}
	})

	t.Run("what they would be there changed since they were shown it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme, insideFor(
			identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleAdmin, AppRole: "Editor"}, insideAll("Viewer"),
		))
		row := b.asks(ctx, t, app)
		j, err := b.judges(ctx, t, app, row)
		require.NoError(t, err)
		require.Equal(t, "Editor", j.Opened.AppRole)
		b.becomes(ctx, t, b.place, identity.RoleMember)

		next, err := b.approve(ctx, &row, &app, j)
		insideRefused(t, err, connect.CodeAborted, refusal.AppSessionChanged)
		assert.Empty(t, next)
		undone(ctx, t, b, app, row)
	})

	t.Run("the request was decided since they were shown it", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme)
		row := b.asks(ctx, t, app)
		j, err := b.judges(ctx, t, app, row)
		require.NoError(t, err)
		_, err = b.Decide(ctx, row.ID, 1, false)
		require.NoError(t, err)
		denied := b.stands(ctx, t, row.ID)
		require.Equal(t, store.RequestDenied, denied.Status)

		next, err := b.approve(ctx, &row, &app, j)
		insideRefused(t, err, connect.CodeAborted, refusal.AppRequestChanged)
		assert.Empty(t, next)
		undone(ctx, t, b, app, denied)
	})

	t.Run("what cannot be written to the audit list does not happen", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme, decideAgreeing)
		row := b.asks(ctx, t, app)
		b.events.fault = errInside
		next, err := b.Decide(ctx, row.ID, 1, true)
		require.ErrorIs(t, err, errInside)
		assert.Empty(t, next)
		assert.Equal(t, row, b.stands(ctx, t, row.ID))
		assert.Zero(t, b.live(ctx, t, app))
		kept, err := b.d.Consents.Get(ctx, b.alice.id, app.Client.ID)
		require.NoError(t, err)
		assert.Nil(t, kept)
	})

	t.Run("an agreement is kept where one was asked, and only by a yes", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		agreed := func(app Registered) *store.OIDCConsent {
			t.Helper()
			kept, err := b.d.Consents.Get(ctx, b.alice.id, app.Client.ID)
			require.NoError(t, err)
			return kept
		}
		own := b.app(ctx, t, b.acme)
		b.agrees(ctx, t, b.asks(ctx, t, own))
		assert.Nil(t, agreed(own))

		asking := b.app(ctx, t, b.acme, decideAgreeing)
		_, err := b.Decide(ctx, b.asks(ctx, t, asking).ID, 1, false)
		require.NoError(t, err)
		assert.Nil(t, agreed(asking))
		b.agrees(ctx, t, b.asks(ctx, t, asking))
		want := &store.OIDCConsent{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: b.alice.id, ClientID: asking.Client.ID, ClientRevision: 1,
			Scopes: []string{ScopeOpenID}, GrantedAtMs: insideAt,
		}
		assert.Equal(t, want, agreed(asking))
		b.later(insideMinute)
		b.agrees(ctx, t, b.asks(ctx, t, asking))
		assert.Equal(t, want, agreed(asking), "it was not asked again")
	})

	t.Run("an app that speaks SAML", func(t *testing.T) {
		t.Parallel()
		b, ctx := newDecideBench(t)
		app := b.app(ctx, t, b.acme, requestSAML(NameIDAddress))
		speaks := func(row *store.OIDCRequest) {
			row.RedirectURI, row.State, row.Nonce, row.Challenge, row.Scopes = samlACS, "", "", "", []string{}
			row.SAML = json.RawMessage(`{}`)
		}
		row := b.asks(ctx, t, app, speaks)
		next, err := b.Decide(ctx, row.ID, 1, true)
		require.NoError(t, err)
		address, query := requestGoes(t, next)
		assert.Equal(t, ownersOrigin+SAMLAnswerPath, address)
		require.Len(t, query, 1)
		assert.Equal(t, digest(query.Get("code")), b.stands(ctx, t, row.ID).CodeHash)
		assert.Equal(t, 1, b.live(ctx, t, app))

		project := identity.ProjectOf(ctx)
		project.Ways.AddressInTokens = false
		row = b.asks(ctx, t, app, speaks)
		next, err = b.Decide(identity.WithProject(ctx, project), row.ID, 1, true)
		insideRefused(t, err, connect.CodeFailedPrecondition, refusal.AppNoAddress)
		assert.Empty(t, next)
		assert.Equal(t, store.RequestPending, b.stands(ctx, t, row.ID).Status)
		assert.Len(t, b.lines(ctx, t, "app_opened"), 1)
	})
}

func TestDenied(t *testing.T) {
	t.Parallel()
	row := &store.OIDCRequest{RedirectURI: requestBack + "?page=7", State: "s"}
	ours := New(Deps{Origins: ownersOrigins{}})

	next, err := ours.denied(t.Context(), row, &Registered{App: identity.App{Kind: KindOIDC}})
	require.NoError(t, err)
	assert.Equal(t, requestBack+"?error=access_denied&error_description=the+human+declined"+
		"&iss=https%3A%2F%2Fauth.example.com%2Foidc&page=7&state=s", next)

	next, err = ours.denied(t.Context(), row, &Registered{App: identity.App{Kind: KindSAML}})
	require.NoError(t, err)
	assert.Equal(t, ownersOrigin+SAMLAnswerPath+"?declined=true", next, "there is no code, so the page has nothing to hand over")

	for _, kind := range []string{KindOIDC, KindSAML} {
		next, err := New(Deps{Origins: tokensOrigin{fault: errInside}}).denied(t.Context(), row,
			&Registered{App: identity.App{Kind: kind}})
		require.ErrorIs(t, err, errInside)
		assert.Empty(t, next)
	}
}

func TestOpenedBy(t *testing.T) {
	t.Parallel()
	fresh := openingDashboards
	fresh.FreshSeconds = 300
	twice := []openingWith{
		openingShows(identity.WayPassword, "", openingHour), openingShows(identity.WayEmailCode, "work", openingMinute),
	}
	for _, tc := range []struct {
		name  string
		app   identity.App
		who   identity.Visitor
		since int64
		want  []string
	}{
		{"both", openingDashboards, openingAtAcme(twice...), 0, []string{identity.WayPassword, identity.WayEmailCode}},
		{"those new enough for the app", fresh, openingAtAcme(twice...), 0, []string{identity.WayEmailCode}},
		{
			"those new enough for its request", openingDashboards, openingAtAcme(twice...), openingNow - 2*openingMinute,
			[]string{identity.WayEmailCode},
		},
		{
			"a company's sign-in does not open an app of the project", openingBoard,
			openingAtHome(openingByPassword(), openingBySignIn(true)), 0,
			[]string{identity.WayPassword},
		},
		{"none", openingDashboards, openingAtAcme(), 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var ways []string
			for _, proof := range openedBy(tc.app, judged{Visitor: tc.who, SinceMs: tc.since}) {
				ways = append(ways, proof.Way)
			}
			assert.Equal(t, tc.want, ways)
		})
	}
}

func TestAMROf(t *testing.T) {
	t.Parallel()
	by := func(ways ...string) []identity.SessionProof {
		proofs := make([]identity.SessionProof, len(ways))
		for i, way := range ways {
			proofs[i].Way = way
		}
		return proofs
	}
	for _, tc := range []struct {
		name   string
		proofs []identity.SessionProof
		want   string
	}{
		{"none", nil, ""},
		{"a password", by(identity.WayPassword), "pwd"},
		{"a passkey that was unlocked", []identity.SessionProof{{Way: identity.WayPasskey, TwoSteps: true}}, "hwk mfa user"},
		{"a passkey that was only touched", by(identity.WayPasskey), "hwk user"},
		{"a password and a passkey that was only touched", by(identity.WayPassword, identity.WayPasskey), "hwk mfa pwd user"},
		{"a code by mail", by(identity.WayEmailCode), "otp"},
		{"a code by phone", by(identity.WayPhoneCode), "otp sms"},
		{"a provider", by(identity.WayProvider), "fed"},
		{"a company's sign-in", by(identity.WayCompany), "fed"},
		{"a session from before proofs were kept", by(identity.WayEarlier), ""},
		{"an authenticator alone is no first step", by(identity.WayAuthenticator), "otp"},
		{"a password and an authenticator", by(identity.WayPassword, identity.WayAuthenticator), "mfa otp pwd"},
		{"a recovery code and a code by mail", by(identity.WayRecoveryCode, identity.WayEmailCode), "kba mfa otp"},
		{"a password and a code by mail are both first steps", by(identity.WayPassword, identity.WayEmailCode), "otp pwd"},
		{"a provider says nothing of steps", []identity.SessionProof{{Way: identity.WayProvider, TwoSteps: true}}, "fed"},
		{"a company that said two steps", []identity.SessionProof{{Way: identity.WayCompany, TwoSteps: true}}, "fed mfa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, strings.Join(amrOf(tc.proofs), " "))
		})
	}
}

func TestAuthTimeOf(t *testing.T) {
	t.Parallel()
	password := identity.SessionProof{Way: identity.WayPassword, ProvedAtMs: 10_999}
	code := identity.SessionProof{Way: identity.WayEmailCode, ProvedAtMs: 20_000}
	authenticator := identity.SessionProof{Way: identity.WayAuthenticator, ProvedAtMs: 30_000}
	for _, tc := range []struct {
		name   string
		proofs []identity.SessionProof
		want   int64
	}{
		{"one, in whole seconds", []identity.SessionProof{password}, 10},
		{"the newest of two, whatever their order", []identity.SessionProof{code, password}, 20},
		{"a second step that is newer is no sign-in", []identity.SessionProof{password, authenticator}, 10},
		{"a second step alone", []identity.SessionProof{authenticator}, 0},
		{"none", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, authTimeOf(tc.proofs))
		})
	}
}
