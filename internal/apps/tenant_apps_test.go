package apps

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityv1 "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// ownersNew is a company's new app that keeps a secret.
func ownersNew(tenantID string, change ...func(*Registration)) TenantApp {
	return TenantApp{TenantID: tenantID, Type: store.ClientConfidential, Registration: ownersWiki(change...)}
}

// ownersNext is a change of a company's app that was read at a revision.
func ownersNext(app Registered, was int64, change ...func(*Registration)) TenantApp {
	return TenantApp{TenantID: app.App.TenantID, ClientID: app.Client.ID, WasRevision: was, Registration: ownersWiki(change...)}
}

// ownersAsked gives a call for a company's app a request id, and the request it came with.
func ownersAsked(want TenantApp, requestID string) TenantApp {
	want.RequestID, want.Request = requestID, &identityv1.SetTenantAppRequest{
		TenantId: want.TenantID, ClientId: want.ClientID, ClientRequestId: requestID,
		Settings: &identityv1.OIDCClientSettings{Name: want.Name},
	}
	return want
}

func TestSetTenantApp(t *testing.T) {
	t.Parallel()

	t.Run("a new one, then a change, then one with a new secret", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
		ctx := b.as(alice, "SetTenantApp")

		added, first, err := b.SetTenantApp(ctx, ownersNew(acme))
		require.NoError(t, err)
		assert.Equal(t, Listed{Registered: b.stands(t, added.Client.ID)}, added)
		assert.Equal(t, acme, added.App.TenantID)
		assert.Equal(t, alice.id, added.App.UpdatedBy)
		assert.True(t, b.passes(t, added.Client.ID, first))
		line := b.did(t, added.Client.ID, didCreate)
		assert.Equal(t, acme, line.TenantID, "it stands in the company's own list")
		assert.Equal(t, alice.id, line.Actor)

		changed, none, err := b.SetTenantApp(ctx, ownersNext(added.Registered, 1, ownersNamed("Handbook")))
		require.NoError(t, err)
		assert.Empty(t, none)
		assert.Equal(t, "Handbook", changed.Client.Name)
		assert.Equal(t, int64(2), changed.Client.Revision)
		assert.True(t, b.passes(t, added.Client.ID, first), "a change leaves the secret")

		want := ownersNext(added.Registered, 2)
		want.NewSecret = true
		rotated, second, err := b.SetTenantApp(ctx, want)
		require.NoError(t, err)
		assert.Equal(t, "Wiki", rotated.Client.Name)
		assert.Equal(t, rotated.Registered, b.stands(t, added.Client.ID))
		assert.True(t, b.passes(t, added.Client.ID, second))
		assert.False(t, b.passes(t, added.Client.ID, first))
	})

	t.Run("a new secret by itself puts nobody out", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
		app, first := b.ofCompany(t, acme)
		session := b.inside(t, app, alice)
		want := ownersNext(app, 1)
		want.NewSecret = true
		rotated, second, err := b.SetTenantApp(b.ctx, want)
		require.NoError(t, err)
		assert.EqualValues(t, 2, rotated.Client.Revision)
		assert.False(t, b.passes(t, app.Client.ID, first))
		assert.True(t, b.passes(t, app.Client.ID, second))
		b.stillInside(t, session)
		assert.Empty(t, b.audited(t, "app_closed"))
	})

	t.Run("a repeat gives the app and no secret", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme := b.company(t, "acme")
		want := ownersAsked(ownersNew(acme), "one")
		added, secret, err := b.SetTenantApp(b.ctx, want)
		require.NoError(t, err)
		before := b.kept(t)
		again, none, err := b.SetTenantApp(b.ctx, want)
		require.NoError(t, err)
		assert.Equal(t, added, again)
		assert.Empty(t, none)
		assert.Equal(t, before, b.kept(t))
		assert.True(t, b.passes(t, added.Client.ID, secret), "the first answer's still passes")

		_, _, err = b.SetTenantApp(b.ctx, ownersAsked(ownersNew(acme, ownersNamed("Handbook")), "one"))
		ownersRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Equal(t, before, b.kept(t))
	})

	t.Run("a refused one keeps nothing of its request id", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		want := ownersAsked(ownersNew(b.company(t, "acme"), ownersForGroup(identity.NewID())), "one")
		_, _, err := b.SetTenantApp(b.ctx, want)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppLineInvalid)
		want.Registration = ownersWiki()
		_, secret, err := b.SetTenantApp(b.ctx, want)
		require.NoError(t, err)
		assert.NotEmpty(t, secret)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, beta := b.company(t, "acme"), b.company(t, "beta")
		app, _ := b.ofCompany(t, acme)
		betas, _ := b.ofCompany(t, beta)
		projects, _ := b.own(t)
		of := func(tenantID string, app Registered) TenantApp {
			want := ownersNext(app, 1, ownersNamed("Taken"))
			want.TenantID = tenantID
			return want
		}
		but := func(want TenantApp, change func(*TenantApp)) TenantApp {
			change(&want)
			return want
		}
		for name, tt := range map[string]struct {
			want   TenantApp
			code   connect.Code
			reason refusal.Reason
		}{
			"another company's":  {of(acme, betas), connect.CodeNotFound, refusal.AppUnknown},
			"the project's":      {of(acme, projects), connect.CodeNotFound, refusal.AppUnknown},
			"an old revision":    {but(of(acme, app), func(w *TenantApp) { w.WasRevision = 9 }), connect.CodeAborted, refusal.AppRevisionStale},
			"no revision":        {but(of(acme, app), func(w *TenantApp) { w.WasRevision = 0 }), connect.CodeInvalidArgument, refusal.AppSettingsInvalid},
			"a type of a change": {but(of(acme, app), func(w *TenantApp) { w.Type = store.ClientPublic }), connect.CodeInvalidArgument, refusal.AppTypeFixed},
			"a new one without a type": {
				but(ownersNew(acme), func(w *TenantApp) { w.Type = "" }),
				connect.CodeInvalidArgument, refusal.AppTypeFixed,
			},
			"a new one with a revision": {
				but(ownersNew(acme), func(w *TenantApp) { w.WasRevision = 1 }),
				connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			},
			"a new one that asks for a secret": {
				but(ownersNew(acme), func(w *TenantApp) { w.NewSecret = true }),
				connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			},
		} {
			before := b.kept(t)
			_, secret, err := b.SetTenantApp(b.ctx, tt.want)
			ownersRefused(t, err, tt.code, tt.reason)
			assert.Empty(t, secret, name)
			assert.Equal(t, before, b.kept(t), name)
		}
		assert.Equal(t, app, b.stands(t, app.Client.ID))
		assert.Equal(t, betas, b.stands(t, betas.Client.ID))
		assert.Equal(t, projects, b.stands(t, projects.Client.ID))
	})

	t.Run("a public one has no secret to change, and a change with it is undone", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		want := ownersNew(b.company(t, "acme"))
		want.Type = store.ClientPublic
		added, secret, err := b.SetTenantApp(b.ctx, want)
		require.NoError(t, err)
		assert.Empty(t, secret)
		next := ownersNext(added.Registered, 1, ownersNamed("Handbook"))
		next.NewSecret = true
		_, _, err = b.SetTenantApp(b.ctx, next)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppHasNoSecret)
		assert.Equal(t, added.Registered, b.stands(t, added.Client.ID))
	})

	t.Run("without a company", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		_, _, err := b.SetTenantApp(b.ctx, ownersNext(app, 1))
		require.ErrorIs(t, err, errNoTenant)
	})

	t.Run("a project that opens no apps", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.settings.provider.On = false
		_, _, err := b.SetTenantApp(b.ctx, ownersNew(b.company(t, "acme")))
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

func TestAddTenantApp(t *testing.T) {
	t.Parallel()
	add := func(b *ownersBench, tenantID string, change ...func(*Registration)) error {
		return b.db.InTx(b.ctx, func(ctx context.Context) error {
			_, _, err := b.addTenantApp(ctx, b.settings.provider, ownersNew(tenantID, change...))
			return err
		})
	}

	t.Run("as many as it may have, and companies apart", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.ways(func(w *identity.ProjectWays) { w.TenantApps = 2 })
		acme, beta := b.company(t, "acme"), b.company(t, "beta")
		b.own(t)
		require.NoError(t, add(b, acme))
		require.NoError(t, add(b, acme), "the last one")
		before := b.kept(t)
		ownersRefused(t, add(b, acme), connect.CodeFailedPrecondition, refusal.AppsTooMany)
		assert.Equal(t, before, b.kept(t))
		require.NoError(t, add(b, beta))
	})

	t.Run("two at once for the last place", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.ways(func(w *identity.ProjectWays) { w.TenantApps = 1 })
		for _, name := range []string{"acme", "beta", "gamma", "delta", "epsilon"} {
			tenantID := b.company(t, name)
			try := func() error { return add(b, tenantID) }
			errs := ownersAtOnce(try, try)
			assert.Equal(t, 1, ownersFailed(t, errs, connect.CodeFailedPrecondition, refusal.AppsTooMany))
			apps, err := b.d.Apps.OfTenant(b.ctx, tenantID)
			require.NoError(t, err)
			assert.Len(t, apps, 1)
		}
	})

	t.Run("a project that takes none of its companies", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		b.ways(func(w *identity.ProjectWays) { w.TenantApps = 0 })
		ownersRefused(t, add(b, b.company(t, "acme")), connect.CodeFailedPrecondition, refusal.AppsNotTaken)
		assert.Zero(t, b.kept(t))
	})

	t.Run("a line for another company's group", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		betas := b.group(t, b.company(t, "beta"), "on call")
		ownersRefused(t, add(b, b.company(t, "acme"), ownersForGroup(betas)), connect.CodeInvalidArgument, refusal.AppLineInvalid)
		assert.Zero(t, b.kept(t))
	})
}

func TestRemoveTenantApp(t *testing.T) {
	t.Parallel()

	t.Run("its people are out, and nothing of it is left", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		app, secret := b.ofCompany(t, acme)
		session := b.inside(t, app, alice)
		token := b.reads(t, app, session)
		code := b.request(t, app, session, func(row *store.OIDCRequest) {
			row.AppSessionID, row.CodeHash, row.CodeExpiresAtMs = "", digest("a code"), ownersNow+ownersMinute
		})
		require.NoError(t, b.d.Consents.Put(b.ctx, store.OIDCConsent{
			ProjectID: b.project(), UserID: alice.id, ClientID: app.Client.ID, ClientRevision: 1,
			Scopes: []string{ScopeOpenID}, GrantedAtMs: ownersNow,
		}))

		require.NoError(t, b.RemoveTenantApp(b.ctx, acme, app.Client.ID))
		b.putOut(t, EndedAppRemoved, ownersEnds, session)
		assert.Equal(t, []string{app.Client.ID}, b.programs.ended, "what it did for people ends with it")
		due, err := b.d.Openings.Due(b.ctx, ownersNow, 10, 10)
		require.NoError(t, err)
		require.Len(t, due, 1, "the app is told though it is gone")
		assert.Equal(t, session.ID, due[0].ID)

		gone, err := b.registered(b.ctx, app.Client.ID)
		require.NoError(t, err)
		assert.Nil(t, gone)
		assert.False(t, b.passes(t, app.Client.ID, secret))
		waiting, err := b.d.Requests.ByCode(b.ctx, code.CodeHash)
		require.NoError(t, err)
		assert.Nil(t, waiting)
		read, err := b.d.Requests.ByAccessToken(b.ctx, digest(token))
		require.NoError(t, err)
		assert.Nil(t, read)
		agreed, err := b.d.Consents.Get(b.ctx, alice.id, app.Client.ID)
		require.NoError(t, err)
		assert.Nil(t, agreed)

		line := b.did(t, app.Client.ID, didRemove)
		assert.Equal(t, acme, line.TenantID)
		changes, rest := changesTold(t, line)
		assert.JSONEq(t, `{"what": "removed", "put_out": 1}`, rest)
		assert.Equal(t, changesSaid(t, &app, nil), changes)
		assert.Empty(t, b.audited(t, "staff_change"), "nobody of the staff did it")

		before := b.kept(t)
		require.NoError(t, b.RemoveTenantApp(b.ctx, acme, app.Client.ID), "a repeat answers as the first did")
		assert.Equal(t, before, b.kept(t))
	})

	t.Run("not theirs", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme := b.company(t, "acme")
		betas, _ := b.ofCompany(t, b.company(t, "beta"))
		projects, _ := b.own(t)
		session := b.inside(t, projects, b.person(t, "alice@example.com"))
		before := b.kept(t)
		for name, clientID := range map[string]string{
			"another company's":       betas.Client.ID,
			"the project's":           projects.Client.ID,
			"something that is no id": "wiki",
		} {
			err := b.RemoveTenantApp(b.ctx, acme, clientID)
			assert.Equal(t, "no such app", ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown).Say, name)
		}
		require.ErrorIs(t, b.RemoveTenantApp(b.ctx, "", projects.Client.ID), errNoTenant)
		assert.Equal(t, before, b.kept(t))
		b.stillInside(t, session)
	})

	t.Run("by staff", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme := b.company(t, "acme")
		app, _ := b.ofCompany(t, acme)
		require.NoError(t, b.RemoveTenantApp(b.asStaff("RemoveTenantApp"), acme, app.Client.ID))
		lines := b.audited(t, "staff_change")
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].TenantID)
		assert.Equal(t, app.Client.ID, lines[0].Target)
		assert.JSONEq(t, `{"what": "app_removed", "reason": "asked by phone"}`, string(lines[0].Details))
	})

	t.Run("while somebody opens it", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		for range 10 {
			app, _ := b.ofCompany(t, acme)
			at, err := b.visitor(b.ctx, app.App, alice.id, alice.sid, "")
			require.NoError(t, err)
			opening := b.Open(app.App, app.Lines, at.Token, at.Visitor, at.Groups)
			require.True(t, opening.MayOpen)
			errs := ownersAtOnce(
				func() error { return b.RemoveTenantApp(b.ctx, acme, app.Client.ID) },
				func() error {
					_, err := b.Begin(b.ctx, app.App, app.Client.Revision, opening, alice.id, alice.sid)
					return err
				},
			)
			require.NoError(t, errs[0])
			if errs[1] != nil {
				var refused *identity.Refusal
				require.ErrorAs(t, errs[1], &refused, "whoever comes second is told that the app is gone")
			}
			live, err := b.d.Openings.Live(b.ctx, store.AppSessionsOf{ClientID: app.Client.ID}, ownersNow)
			require.NoError(t, err)
			assert.Empty(t, live)
		}
	})
}

func TestTenantApps(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme, beta, bare := b.company(t, "acme"), b.company(t, "beta"), b.company(t, "gamma")
	wiki, _ := b.ofCompany(t, acme, ownersNamed("wiki"))
	runbooks, _ := b.ofCompany(t, acme, ownersNamed("Runbooks"), ownersOff)
	reports, _ := b.ofCompany(t, acme, ownersNamed("Reports"))
	betas, _ := b.ofCompany(t, beta)
	b.own(t)
	b.inside(t, wiki, b.person(t, "alice@example.com"))

	apps, err := b.TenantApps(b.ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, []string{"Reports", "Runbooks", "wiki"}, ownersNames(apps), "by name, however it is written")
	assert.Equal(t, []Listed{{Registered: reports}, {Registered: runbooks}, {Registered: wiki, Inside: 1}}, apps)
	assert.True(t, apps[1].Client.Disabled)

	apps, err = b.TenantApps(b.ctx, beta)
	require.NoError(t, err)
	assert.Equal(t, []Listed{{Registered: betas}}, apps)

	apps, err = b.TenantApps(b.ctx, bare)
	require.NoError(t, err)
	assert.Empty(t, apps)

	_, err = b.TenantApps(b.ctx, "")
	require.ErrorIs(t, err, errNoTenant)

	t.Run("two of one name stand by their ids", func(t *testing.T) {
		one, _ := b.ofCompany(t, bare)
		two, _ := b.ofCompany(t, bare)
		apps, err := b.TenantApps(b.ctx, bare)
		require.NoError(t, err)
		require.Len(t, apps, 2)
		assert.Negative(t, strings.Compare(apps[0].Client.ID, apps[1].Client.ID))
		assert.ElementsMatch(t, []string{one.Client.ID, two.Client.ID}, []string{apps[0].Client.ID, apps[1].Client.ID})
	})
}

func TestSetTenantAppAtTheProductsOwnAddress(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleAdmin, "alice@acme.example")
	ctx := b.as(alice, "SetTenantApp")
	home := func(r *Registration) {
		r.RedirectURIs, r.LaunchURL, r.SignOutURL = []string{ownersOrigin + "/auth/oidc"}, "", ""
	}

	want := ownersNew(acme)
	home(&want.Registration)
	_, _, err := b.SetTenantApp(ctx, want)
	ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)

	added, _, err := b.SetTenantApp(ctx, ownersNew(acme))
	require.NoError(t, err)
	_, _, err = b.SetTenantApp(ctx, ownersNext(added.Registered, 1, home))
	ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
	assert.Equal(t, added.Registered, b.stands(t, added.Client.ID), "the app is as it was")
}
