package apps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// ownersOpens says whether an app of the project opens for somebody at its door.
func ownersOpens(t *testing.T, b *ownersBench, app Registered, p ownersHuman) bool {
	t.Helper()
	at, err := b.visitor(b.ctx, app.App, p.id, p.sid, "")
	require.NoError(t, err)
	return b.Open(app.App, app.Lines, at.Token, at.Visitor, at.Groups).MayOpen
}

// ownersNames returns the names of some apps, in the order they came.
func ownersNames(apps []Listed) []string {
	names := make([]string, len(apps))
	for i, app := range apps {
		names[i] = app.Client.Name
	}
	return names
}

func TestCreateClient(t *testing.T) {
	t.Parallel()

	t.Run("one that keeps a secret", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, secret, err := b.CreateClient(b.ctx, "", store.ClientConfidential, ownersWiki())
		require.NoError(t, err)

		assert.Equal(t, app.Registered, b.stands(t, app.Client.ID))
		read, err := b.GetClient(b.ctx, "", app.Client.ID)
		require.NoError(t, err)
		assert.Equal(t, read, app, "the answer says of it all that a later reading does")
		assert.True(t, goodClientID(app.Client.ID), app.Client.ID)
		assert.Empty(t, app.App.TenantID)
		assert.Equal(t, int64(1), app.Client.Revision)
		assert.Equal(t, ownersNow, app.Client.SecretRotatedAtMs)
		assert.True(t, b.passes(t, app.Client.ID, secret))
		assert.False(t, b.passes(t, app.Client.ID, secret[1:]))

		line := b.did(t, app.Client.ID, didCreate)
		assert.Equal(t, identity.CallerOf(b.ctx).By(), line.Actor)
		assert.Empty(t, line.TenantID)
		changes, rest := changesTold(t, line)
		assert.JSONEq(t, `{"what": "created", "type": "confidential", "kind": "oidc", "lines": 1}`, rest)
		assert.Equal(t, changesSaid(t, nil, &app.Registered), changes)
		logged := b.logs.FilterMessage("app_changed").All()
		require.Len(t, logged, 1)
		assert.Equal(t, app.Client.ID, logged[0].ContextMap()["client_id"])
	})

	t.Run("one that cannot keep a secret", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, secret, err := b.CreateClient(b.ctx, b.project(), store.ClientPublic, ownersWiki())
		require.NoError(t, err)
		assert.Empty(t, secret)
		assert.Empty(t, app.Client.SecretHash)
		assert.Zero(t, app.Client.SecretRotatedAtMs)
		assert.False(t, b.passes(t, app.Client.ID, ""))
	})

	t.Run("without a line it opens for nobody", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		alice := b.person(t, "alice@example.com")
		shut, _ := b.own(t, ownersFor())
		assert.False(t, ownersOpens(t, b, shut, alice))
		all, _ := b.own(t)
		assert.True(t, ownersOpens(t, b, all, alice))
	})

	t.Run("one too many", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		for range ownersMost {
			b.own(t)
		}
		before := b.kept(t)
		_, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki())
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppsTooMany)
		assert.Equal(t, before, b.kept(t))
	})

	t.Run("two at once for the last place", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		for range ownersMost - 1 {
			b.own(t)
		}
		create := func() error {
			_, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki())
			return err
		}
		errs := ownersAtOnce(create, create)
		assert.Equal(t, 1, ownersFailed(t, errs, connect.CodeFailedPrecondition, refusal.AppsTooMany))
		assert.Equal(t, ownersMost, b.kept(t).clients)
	})

	for name, tt := range map[string]struct {
		change func(t *testing.T, b *ownersBench) func(*Registration)
		code   connect.Code
		reason refusal.Reason
	}{
		"a group of a company": {func(t *testing.T, b *ownersBench) func(*Registration) {
			t.Helper()
			return ownersForGroup(b.group(t, b.company(t, "acme"), "on call"))
		}, connect.CodeInvalidArgument, refusal.AppLineInvalid},
		"a role that a project does not have": {func(*testing.T, *ownersBench) func(*Registration) {
			return ownersFor(identity.AppAccess{WhoKind: WhoRole, Who: identity.RoleMember})
		}, connect.CodeInvalidArgument, refusal.AppLineInvalid},
		"an entity id that another app has": {func(t *testing.T, b *ownersBench) func(*Registration) {
			t.Helper()
			b.own(t, ownersSAML("https://wiki.example.com/saml"))
			return ownersSAML("https://wiki.example.com/saml")
		}, connect.CodeAlreadyExists, refusal.AppEntityTaken},
		"settings that contradict each other": {func(*testing.T, *ownersBench) func(*Registration) {
			return func(r *Registration) { r.RedirectURIs = nil }
		}, connect.CodeInvalidArgument, refusal.AppSettingsInvalid},
		"a project that opens no apps": {func(_ *testing.T, b *ownersBench) func(*Registration) {
			b.settings.provider.On = false
			return ownersNamed("Wiki")
		}, connect.CodeFailedPrecondition, refusal.AppProviderOff},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newOwnersBench(t)
			r := ownersWiki(tt.change(t, b))
			before := b.kept(t)
			app, secret, err := b.CreateClient(b.ctx, "", store.ClientConfidential, r)
			ownersRefused(t, err, tt.code, tt.reason)
			assert.Empty(t, secret)
			assert.Zero(t, app)
			assert.Equal(t, before, b.kept(t), "nothing of it is kept")
		})
	}
}

// ownersFailed says how many of these were refused, with this code and reason and no other.
func ownersFailed(t *testing.T, errs []error, code connect.Code, reason refusal.Reason) int {
	t.Helper()
	failed := 0
	for _, err := range errs {
		if err != nil {
			ownersRefused(t, err, code, reason)
			failed++
		}
	}
	return failed
}

func TestGetClient(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	other := identity.ProjectOf(storetest.Project(t, b.db)).ID
	app, _ := b.own(t)
	companys, _ := b.ofCompany(t, b.company(t, "acme"))

	got, err := b.GetClient(b.ctx, b.project(), app.Client.ID)
	require.NoError(t, err)
	assert.Equal(t, Listed{Registered: app}, got)

	for name, tt := range map[string]struct{ projectID, clientID string }{
		"a company's":             {"", companys.Client.ID},
		"one that is not there":   {"", clientPrefix + strings.Repeat("a", 26)},
		"no id":                   {"", ""},
		"asked of another one's":  {other, app.Client.ID},
		"something that is no id": {"", "wiki"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.GetClient(b.ctx, tt.projectID, tt.clientID)
			refused := ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
			assert.Equal(t, "no such app", refused.Say)
		})
	}
	t.Run("a project that opens no apps", func(t *testing.T) {
		b.settings.provider.On = false
		_, err := b.GetClient(b.ctx, "", app.Client.ID)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

func TestListClients(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newOwnersBench(t, cut.Into)
	reads := 0
	page := func(t *testing.T, afterID string, limit int) []Listed {
		t.Helper()
		reads = 0
		apps, err := b.ListClients(b.ctx, "", afterID, limit)
		require.NoError(t, err)
		return apps
	}
	cut.When(func(string) storetest.Fate { reads++; return storetest.Answered })

	assert.Empty(t, page(t, "", 0), "a project without apps")

	b.ofCompany(t, b.company(t, "acme"), ownersNamed("Runbooks"))
	first, _ := b.own(t, ownersNamed("Wiki"))
	second, _ := b.own(t, ownersNamed("Reports"))
	bare, _ := b.own(t, ownersNamed("Nobody's"), ownersFor())
	want := []Registered{first, second, bare}
	slices.SortFunc(want, func(a, b Registered) int { return strings.Compare(a.Client.ID, b.Client.ID) })

	t.Run("two pages, and none of a company's", func(t *testing.T) {
		one := page(t, "", 2)
		require.Len(t, one, 2)
		two := page(t, one[1].Client.ID, 2)
		require.Len(t, two, 1)
		for i, got := range append(one, two...) {
			assert.Equal(t, want[i].Client, got.Client)
			assert.Equal(t, want[i].App, got.App)
			assert.ElementsMatch(t, want[i].Lines, got.Lines)
		}
	})
	t.Run("as many reads for three apps as for one", func(t *testing.T) {
		page(t, "", 1)
		one := reads
		assert.Len(t, page(t, "", 0), 3)
		assert.Equal(t, one, reads)
	})
	for name, tt := range map[string]struct {
		afterID string
		limit   int
	}{
		"fewer than none":                  {"", -1},
		"more than a page has":             {"", maxPage + 1},
		"after something that is no app's": {"wiki", 0},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := b.ListClients(b.ctx, "", tt.afterID, tt.limit)
			ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
		})
	}
	t.Run("a project that opens no apps", func(t *testing.T) {
		b.settings.provider.On = false
		_, err := b.ListClients(b.ctx, "", "", 0)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

func TestAppsTogether(t *testing.T) {
	t.Parallel()
	everyone, crew := identity.AppAccess{ClientID: "b", WhoKind: WhoEveryone}, identity.AppAccess{ClientID: "b", WhoKind: WhoGroup, Who: "crew"}
	got := appsTogether(
		[]store.OIDCClient{{ProjectID: "one", ID: "a"}, {ProjectID: "one", ID: "b"}},
		[]identity.App{{ProjectID: "one", ClientID: "b", TenantID: "acme", Kind: KindGate, SessionSeconds: 900}},
		[]identity.AppAccess{crew, everyone},
	)
	assert.Equal(t, []Registered{
		{
			Client: store.OIDCClient{ProjectID: "one", ID: "a"},
			App:    identity.App{ProjectID: "one", ClientID: "a", Kind: KindOIDC, SessionSeconds: defaultSessionSeconds},
		},
		{
			Client: store.OIDCClient{ProjectID: "one", ID: "b"},
			App:    identity.App{ProjectID: "one", ClientID: "b", TenantID: "acme", Kind: KindGate, SessionSeconds: 900},
			Lines:  []identity.AppAccess{crew, everyone},
		},
	}, got)
	assert.Empty(t, appsTogether(nil, nil, nil))
}

func TestUpdateClient(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	app, secret := b.own(t)
	companys, _ := b.ofCompany(t, b.company(t, "acme"))
	b.clock.Add(ownersMinute)

	changed, err := b.UpdateClient(b.ctx, b.project(), app.Client.ID, 1, ownersWiki(ownersNamed("Handbook")))
	require.NoError(t, err)
	assert.Equal(t, "Handbook", changed.Client.Name)
	assert.Equal(t, int64(2), changed.Client.Revision)
	assert.Equal(t, ownersNow+ownersMinute, changed.Client.UpdatedAtMs)
	assert.Equal(t, ownersNow, changed.Client.CreatedAtMs)
	assert.Equal(t, changed.Registered, b.stands(t, app.Client.ID))
	assert.True(t, b.passes(t, app.Client.ID, secret), "the secret stays")

	for name, tt := range map[string]struct {
		clientID string
		was      int64
		change   func(*Registration)
		code     connect.Code
		reason   refusal.Reason
	}{
		"an old revision":      {app.Client.ID, 1, ownersNamed("Notes"), connect.CodeAborted, refusal.AppRevisionStale},
		"one that is to come":  {app.Client.ID, 3, ownersNamed("Notes"), connect.CodeAborted, refusal.AppRevisionStale},
		"no revision":          {app.Client.ID, 0, ownersNamed("Notes"), connect.CodeInvalidArgument, refusal.AppSettingsInvalid},
		"a company's":          {companys.Client.ID, 1, ownersNamed("Notes"), connect.CodeNotFound, refusal.AppUnknown},
		"settings of no sense": {app.Client.ID, 2, ownersNamed(""), connect.CodeInvalidArgument, refusal.AppSettingsInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			before := b.kept(t)
			_, err := b.UpdateClient(b.ctx, "", tt.clientID, tt.was, ownersWiki(tt.change))
			ownersRefused(t, err, tt.code, tt.reason)
			assert.Equal(t, before, b.kept(t))
			assert.Equal(t, changed.Registered, b.stands(t, app.Client.ID))
		})
	}
	t.Run("a project that opens no apps", func(t *testing.T) {
		b.settings.provider.On = false
		_, err := b.UpdateClient(b.ctx, "", app.Client.ID, 2, ownersWiki())
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

func TestChange(t *testing.T) {
	t.Parallel()

	t.Run("a line that is taken away puts its people out", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		alice := b.person(t, "alice@example.com")
		bob := b.person(t, "bob@example.com")
		alices, bobs := b.inside(t, app, alice), b.inside(t, app, bob)
		elsewhere, _ := b.own(t, ownersNamed("Reports"))
		stays := b.inside(t, elsewhere, alice)

		listed, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersForHuman(alice.id), func(r *Registration) {
			r.SignOutURL = "https://wiki.example.com/another"
		}))
		require.NoError(t, err)
		assert.Zero(t, listed.Inside)
		b.putOut(t, EndedAppChanged, ownersEnds, alices, bobs)
		b.stillInside(t, stays)
		select {
		case <-b.Due():
		default:
			t.Error("the loop that tells apps was not woken")
		}
		changes, rest := changesTold(t, b.did(t, app.Client.ID, didChange))
		assert.JSONEq(t, `{"what": "changed", "revision": 2, "on": true, "lines": 1, "put_out": 2}`, rest)
		assert.Equal(t, []string{"app.access", "app.sign_out_url"}, slices.Sorted(maps.Keys(changes)))
		assert.Equal(t, [2]string{`"https://wiki.example.com/ended"`, `"https://wiki.example.com/another"`}, changes["app.sign_out_url"])
		assert.Len(t, b.audited(t, "app_closed"), 2)
	})

	t.Run("so does another name alone", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		session := b.inside(t, app, b.person(t, "alice@example.com"))
		_, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersNamed("Handbook")))
		require.NoError(t, err)
		b.putOut(t, EndedAppChanged, ownersEnds, session)
	})

	t.Run("a save that changes nothing puts nobody out", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		session := b.inside(t, app, b.person(t, "alice@example.com"))
		before := b.kept(t)
		b.clock.Add(ownersMinute)
		listed, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki())
		require.NoError(t, err)
		assert.Equal(t, app, listed.Registered)
		assert.EqualValues(t, 1, listed.Inside)
		assert.Equal(t, before, b.kept(t))
		b.stillInside(t, session)

		_, err = b.change(b.ctx, "", app.Client.ID, 2, ownersWiki())
		ownersRefused(t, err, connect.CodeAborted, refusal.AppRevisionStale)
	})

	t.Run("an access token of before opens nothing", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		token := b.reads(t, app, b.inside(t, app, b.person(t, "alice@example.com")))
		_, err := b.UserInfo(b.ctx, token)
		require.NoError(t, err)
		_, err = b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersNamed("Handbook")))
		require.NoError(t, err)
		_, err = b.UserInfo(b.ctx, token)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		to := func(name string) func() error {
			return func() error {
				_, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersNamed(name)))
				return err
			}
		}
		errs := ownersAtOnce(to("Handbook"), to("Notes"))
		assert.Equal(t, 1, ownersFailed(t, errs, connect.CodeAborted, refusal.AppRevisionStale))
		won := "Handbook"
		if errs[0] != nil {
			won = "Notes"
		}
		stands := b.stands(t, app.Client.ID)
		assert.Equal(t, won, stands.Client.Name)
		assert.Equal(t, int64(2), stands.Client.Revision)
		assert.Len(t, b.audited(t, "app_changed"), 2, "the one that added it, and the one that won")
	})

	t.Run("switched off", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, secret := b.own(t)
		session := b.inside(t, app, b.person(t, "alice@example.com"))
		listed, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersOff))
		require.NoError(t, err)
		assert.True(t, listed.Client.Disabled)
		b.putOut(t, EndedAppChanged, ownersEnds, session)
		assert.False(t, b.passes(t, app.Client.ID, secret))
	})

	t.Run("whose app it is stays", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme, beta := b.company(t, "acme"), b.company(t, "beta")
		app, _ := b.own(t)
		acmes, _ := b.ofCompany(t, acme)
		for name, tt := range map[string]struct{ tenantID, clientID string }{
			"the project's, asked by a company":       {acme, app.Client.ID},
			"a company's, asked by the project":       {"", acmes.Client.ID},
			"a company's, asked by another":           {beta, acmes.Client.ID},
			"one that is not there, asked by nobody":  {"", clientPrefix + strings.Repeat("a", 26)},
			"one that is not there, asked by company": {acme, clientPrefix + strings.Repeat("a", 26)},
		} {
			_, err := b.change(b.ctx, tt.tenantID, tt.clientID, 1, ownersWiki(ownersNamed("Taken")))
			assert.Equal(t, "no such app", ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown).Say, name)
		}
		listed, err := b.change(b.ctx, acme, acmes.Client.ID, 1, ownersWiki(ownersNamed("Handbook")))
		require.NoError(t, err)
		assert.Equal(t, acme, listed.App.TenantID)
		assert.Equal(t, app, b.stands(t, app.Client.ID))
	})

	t.Run("what was seen of it stays", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		require.NoError(t, b.d.Apps.Saw(b.ctx, app.Client.ID, store.SeenAsking, ownersNow-ownersHour))
		listed, err := b.change(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersNamed("Handbook")))
		require.NoError(t, err)
		assert.Equal(t, ClosesAsks, listed.ClosesBy)
	})
}

func TestRotateSecret(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	app, old := b.own(t)
	public, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki())
	require.NoError(t, err)
	companys, _ := b.ofCompany(t, b.company(t, "acme"))
	session := b.inside(t, app, b.person(t, "alice@example.com"))
	b.clock.Add(ownersMinute)

	listed, secret, err := b.RotateSecret(b.ctx, b.project(), app.Client.ID, 1)
	require.NoError(t, err)
	assert.True(t, b.passes(t, app.Client.ID, secret))
	assert.False(t, b.passes(t, app.Client.ID, old), "the old one stops at once")
	assert.Equal(t, listed.Registered, b.stands(t, app.Client.ID))
	assert.Equal(t, int64(2), listed.Client.Revision)
	assert.Equal(t, ownersNow+ownersMinute, listed.Client.SecretRotatedAtMs)
	assert.Equal(t, int32(1), listed.Inside)
	b.stillInside(t, session)
	changes, rest := changesTold(t, b.did(t, app.Client.ID, didRotateSecret))
	assert.JSONEq(t, `{"what": "secret_rotated", "revision": 2}`, rest)
	assert.Equal(t, map[string][2]string{"client_secret": {}}, changes, "that there is another one, and nothing of either")

	for name, tt := range map[string]struct {
		clientID string
		was      int64
		code     connect.Code
		reason   refusal.Reason
	}{
		"a public app":    {public.Client.ID, 1, connect.CodeFailedPrecondition, refusal.AppHasNoSecret},
		"an old revision": {app.Client.ID, 1, connect.CodeAborted, refusal.AppRevisionStale},
		"no revision":     {app.Client.ID, 0, connect.CodeInvalidArgument, refusal.AppSettingsInvalid},
		"a company's":     {companys.Client.ID, 1, connect.CodeNotFound, refusal.AppUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			before := b.kept(t)
			_, none, err := b.RotateSecret(b.ctx, "", tt.clientID, tt.was)
			ownersRefused(t, err, tt.code, tt.reason)
			assert.Empty(t, none)
			assert.Equal(t, before, b.kept(t))
			assert.True(t, b.passes(t, app.Client.ID, secret))
		})
	}
}

func TestNewSecretFor(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	app, _ := b.own(t)
	give := func(app *Registered, was int64) (secret string, err error) {
		err = b.db.InTx(b.ctx, func(ctx context.Context) error {
			secret, err = b.newSecretFor(ctx, app, was)
			return err
		})
		return secret, err
	}

	t.Run("written", func(t *testing.T) {
		now := app
		secret, err := give(&now, 1)
		require.NoError(t, err)
		assert.Equal(t, digest(secret), now.Client.SecretHash)
		assert.Equal(t, now, b.stands(t, app.Client.ID), "the app is given back as it stands")
	})
	t.Run("an app that was read before the last change", func(t *testing.T) {
		was := app
		_, err := give(&was, 1)
		ownersRefused(t, err, connect.CodeAborted, refusal.AppRevisionStale)
		assert.Equal(t, app, was)
	})
	t.Run("another revision than the one that was read", func(t *testing.T) {
		was := app
		_, err := give(&was, 2)
		ownersRefused(t, err, connect.CodeAborted, refusal.AppRevisionStale)
	})
	t.Run("a public app", func(t *testing.T) {
		public, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki())
		require.NoError(t, err)
		_, err = give(&public.Registered, 1)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppHasNoSecret)
	})
}

func TestNewSecret(t *testing.T) {
	t.Parallel()
	secret, hash := newSecret()
	assert.Len(t, secret, len(secretPrefix)+52)
	assert.True(t, strings.HasPrefix(secret, secretPrefix))
	whole := sha256.Sum256([]byte(secret))
	assert.Equal(t, hex.EncodeToString(whole[:]), hash)
	another, _ := newSecret()
	assert.NotEqual(t, secret, another)
}

func TestDigest(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest("abc"))
	assert.Empty(t, digest(""))
}

func TestNewApp(t *testing.T) {
	t.Parallel()
	s := New(Deps{})
	s.now = func() int64 { return ownersNow }
	ctx := identity.WithCaller(identity.WithProject(t.Context(), identity.Project{ID: "one"}), identity.Caller{UserID: "alice"})

	app, secret := s.newApp(ctx, "acme", store.ClientConfidential, ownersWiki())
	assert.True(t, strings.HasPrefix(app.Client.ID, clientPrefix))
	assert.Equal(t, strings.ToLower(app.Client.ID), app.Client.ID)
	assert.Equal(t, digest(secret), app.Client.SecretHash)
	assert.Equal(t, "one", app.Client.ProjectID)
	assert.Equal(t, "acme", app.App.TenantID)
	assert.Equal(t, "alice", app.App.UpdatedBy)
	assert.Equal(t, app.Client.ID, app.App.ClientID)
	assert.Equal(t, app.Client.ID, app.Lines[0].ClientID)
	for _, at := range []int64{app.Client.CreatedAtMs, app.Client.UpdatedAtMs, app.Client.SecretRotatedAtMs, app.App.UpdatedAtMs} {
		assert.Equal(t, ownersNow, at)
	}

	another, none := s.newApp(ctx, "acme", store.ClientPublic, ownersWiki())
	assert.NotEqual(t, app.Client.ID, another.Client.ID)
	assert.Empty(t, none)
	assert.Empty(t, another.Client.SecretHash)
}

func TestSaveApp(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	save := func(r Registration) (Registered, error) {
		r, err := checkedApp(b.ctx, b.settings.provider, store.ClientConfidential, "", r)
		require.NoError(t, err)
		app, _ := b.newApp(b.ctx, "", store.ClientConfidential, r)
		return app, b.db.InTx(b.ctx, func(ctx context.Context) error {
			if err := b.d.Clients.Insert(ctx, app.Client); err != nil {
				return err
			}
			return b.saveApp(ctx, app)
		})
	}

	t.Run("the app and its lines", func(t *testing.T) {
		app, err := save(ownersWiki())
		require.NoError(t, err)
		assert.Equal(t, app, b.stands(t, app.Client.ID))
	})
	t.Run("an entity id that is taken undoes the client too", func(t *testing.T) {
		_, err := save(ownersWiki(ownersSAML("https://wiki.example.com/saml")))
		require.NoError(t, err)
		before := b.kept(t)
		app, err := save(ownersWiki(ownersSAML("https://wiki.example.com/saml")))
		ownersRefused(t, err, connect.CodeAlreadyExists, refusal.AppEntityTaken)
		assert.Equal(t, before, b.kept(t))
		client, err := b.d.Clients.Get(b.ctx, app.Client.ID)
		require.NoError(t, err)
		assert.Nil(t, client)
	})
}

func TestCheckLines(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme, beta := b.company(t, "acme"), b.company(t, "beta")
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	b.joins(t, bob, beta, identity.RoleMember, "bob@beta.example")
	left := b.person(t, "carol@example.com")
	b.joins(t, left, acme, identity.RoleMember, "carol@acme.example")
	_, err := b.db.Exec(b.ctx, `UPDATE tenant_memberships SET status = $3 WHERE project_id = $1 AND user_id = $2`,
		b.project(), left.id, identity.PlaceInactive)
	require.NoError(t, err)
	robot := b.person(t, "robot@example.com")
	_, err = b.db.Exec(b.ctx, `UPDATE users SET identity_kind = $3, owner_user_id = $4 WHERE project_id = $1 AND id = $2`,
		b.project(), robot.id, identity.UserKindNonHuman, alice.id)
	require.NoError(t, err)
	acmes, betas, projects := b.group(t, acme, "on call"), b.group(t, beta, "crew"), b.group(t, "", "staff")

	there := identity.WithProject(b.ctx, identity.ProjectOf(storetest.Project(t, b.db)))
	storetest.Accounts(there, t, b.db, 1)
	stranger := storetest.AccountID(there, 1)

	group := func(id string) identity.AppAccess { return identity.AppAccess{WhoKind: WhoGroup, Who: id} }
	person := func(id string) identity.AppAccess { return identity.AppAccess{WhoKind: WhoHuman, Who: id} }
	for name, tt := range map[string]struct {
		tenantID string
		lines    []identity.AppAccess
		good     bool
	}{
		"no line":                              {acme, nil, true},
		"everyone and a role":                  {acme, []identity.AppAccess{{WhoKind: WhoEveryone}, {WhoKind: WhoRole, Who: identity.RoleAdmin}}, true},
		"a group of the company, twice":        {acme, []identity.AppAccess{group(acmes), group(acmes)}, true},
		"somebody of the company":              {acme, []identity.AppAccess{person(alice.id)}, true},
		"a group of the project":               {"", []identity.AppAccess{group(projects)}, true},
		"somebody of the project":              {"", []identity.AppAccess{person(bob.id), person(alice.id)}, true},
		"a group of another company":           {acme, []identity.AppAccess{group(betas)}, false},
		"a group of the project in a company":  {acme, []identity.AppAccess{group(projects)}, false},
		"a group of a company in the project":  {"", []identity.AppAccess{group(acmes)}, false},
		"one good group and one that is not":   {acme, []identity.AppAccess{group(acmes), group(betas)}, false},
		"a group that is not there":            {acme, []identity.AppAccess{group(identity.NewID())}, false},
		"somebody without a place":             {acme, []identity.AppAccess{person(bob.id)}, false},
		"somebody who left":                    {acme, []identity.AppAccess{person(left.id)}, false},
		"one good person and one that is not":  {acme, []identity.AppAccess{person(alice.id), person(bob.id)}, false},
		"somebody of another project":          {"", []identity.AppAccess{person(stranger)}, false},
		"the same in a company":                {acme, []identity.AppAccess{person(stranger)}, false},
		"somebody who is not there":            {"", []identity.AppAccess{person("nobody")}, false},
		"the same who is not there, a company": {acme, []identity.AppAccess{person("nobody")}, false},
		"an account that is no person":         {"", []identity.AppAccess{person(robot.id)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := b.db.InTx(b.ctx, func(ctx context.Context) error { return b.checkLines(ctx, tt.tenantID, tt.lines) })
			if tt.good {
				require.NoError(t, err)
				return
			}
			refused := ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppLineInvalid)
			assert.Equal(t, "a line names a group or a person who is not yours", refused.Say, "in the same words for all")
		})
	}
	t.Run("an account that cannot be read", func(t *testing.T) {
		b.people.fault = errors.New("the accounts cannot be read")
		err := b.checkLines(b.ctx, "", []identity.AppAccess{person(alice.id)})
		require.ErrorIs(t, err, b.people.fault)
	})
}

func TestCheckServices(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme := b.company(t, "acme")
	at := func(resource string, scopes ...string) identity.ProgramReach {
		return identity.ProgramReach{Resource: resource, Scopes: scopes}
	}
	files, desk, diary := "https://files.example.com", "https://desk.example.com", "https://diary.example.com"
	const good = "" // Nothing is refused.
	for name, c := range map[string]struct {
		tenantID string
		reach    []identity.ProgramReach
		says     string
	}{
		"none":                               {"", nil, good},
		"with all it has":                    {"", []identity.ProgramReach{at(files)}, good},
		"with some of it":                    {"", []identity.ProgramReach{at(files, "write")}, good},
		"with nothing to have":               {"", []identity.ProgramReach{at("https://empty.example.com")}, good},
		"for the project, wherever it is":    {"", []identity.ProgramReach{at(desk), at(diary)}, good},
		"for a company":                      {acme, []identity.ProgramReach{at(desk, "read"), at(files)}, good},
		"no such service":                    {"", []identity.ProgramReach{at(files), at("https://else.example.com")}, "acts_at, service 2: the project has no such"},
		"one that differs by a slash":        {"", []identity.ProgramReach{at(files + "/")}, "acts_at, service 1: the project has no such"},
		"no name":                            {"", []identity.ProgramReach{at("")}, "acts_at, service 1: the project has no such"},
		"no such scope":                      {"", []identity.ProgramReach{at(files, "read", "delete")}, "acts_at, service 1: the service has no such"},
		"a scope in capitals":                {"", []identity.ProgramReach{at(files, "Read")}, "acts_at, service 1: the service has no such"},
		"an empty scope":                     {"", []identity.ProgramReach{at(files, "")}, "acts_at, service 1: the service has no such"},
		"a scope of one that has none":       {"", []identity.ProgramReach{at("https://empty.example.com", "read")}, "acts_at, service 1: the service has no such"},
		"for a company, one of people alone": {acme, []identity.ProgramReach{at(desk), at(diary)}, "acts_at, service 2: the project has no such"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := b.checkServices(b.ctx, c.tenantID, c.reach)
			if c.says == good {
				require.NoError(t, err)
				return
			}
			registrationRefused(t, err, refusal.AppSettingsInvalid, c.says)
		})
	}

	for name, resource := range map[string]string{"read": ownersBroken, "understood": "https://odd.example.com"} {
		t.Run("one that cannot be "+name, func(t *testing.T) {
			t.Parallel()
			err := b.checkServices(b.ctx, "", []identity.ProgramReach{at(resource)})
			require.Error(t, err)
			var refused *identity.Refusal
			assert.NotErrorAs(t, err, &refused)
		})
	}
}

// ownersActs has an app act at a service, with the scopes named.
func ownersActs(resource string, scopes ...string) func(*Registration) {
	return func(r *Registration) {
		r.ActsAt = append(r.ActsAt, identity.ProgramReach{Resource: resource, Scopes: scopes})
	}
}

// Every way to make or change an app looks at the services it names, and writes none of it where one is not to be had.
func TestWhereAnAppActs(t *testing.T) {
	t.Parallel()
	const files, elsewhere = "https://files.example.com", "https://else.example.com"
	signsNobodyIn := func(r *Registration) { r.Scopes = nil }

	t.Run("an app of the project", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		_, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersActs(elsewhere)))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "acts_at, service 1")
		assert.Zero(t, b.kept(t).clients)

		app, _, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(ownersActs(files, "read"), signsNobodyIn))
		require.NoError(t, err)
		assert.JSONEq(t, `[{"resource": "https://files.example.com", "scopes": ["read"]}]`, string(b.stands(t, app.Client.ID).App.ActsAt))

		_, err = b.UpdateClient(b.ctx, "", app.Client.ID, 1, ownersWiki(ownersActs(files, "delete"), signsNobodyIn))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "acts_at, service 1")
		assert.Equal(t, int64(1), b.stands(t, app.Client.ID).Client.Revision)

		// It signed nobody in before, so it may be left with nothing to do.
		_, err = b.UpdateClient(b.ctx, "", app.Client.ID, 1, ownersWiki(signsNobodyIn))
		require.NoError(t, err)
		assert.JSONEq(t, `[]`, string(b.stands(t, app.Client.ID).App.ActsAt))

		_, _, err = b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki(signsNobodyIn))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "scopes")
	})

	t.Run("one that signs people in keeps openid", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		app, _ := b.own(t)
		_, err := b.UpdateClient(b.ctx, "", app.Client.ID, 1, ownersWiki(signsNobodyIn))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "scopes")
	})

	t.Run("an app of a company", func(t *testing.T) {
		t.Parallel()
		b := newOwnersBench(t)
		acme := b.company(t, "acme")
		const diary = "https://diary.example.com"
		_, _, err := b.SetTenantApp(b.ctx, ownersNew(acme, ownersActs(diary)))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "acts_at, service 1")

		made, _, err := b.SetTenantApp(b.ctx, ownersNew(acme, ownersActs(files)))
		require.NoError(t, err)
		assert.JSONEq(t, `[{"resource": "https://files.example.com"}]`, string(b.stands(t, made.Client.ID).App.ActsAt))
		_, _, err = b.SetTenantApp(b.ctx, ownersNext(made.Registered, 1, ownersActs(files), ownersActs(diary)))
		registrationRefused(t, err, refusal.AppSettingsInvalid, "acts_at, service 2")
	})
}

// An app that was registered as a program has an id without the prefix, and is an app like the others.
func TestAnAppThatWasAProgram(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	const id = "ABCDEFGHIJKLMNOPQRSTUVW234"
	require.NoError(t, b.d.Clients.Insert(b.ctx, store.OIDCClient{
		ProjectID: b.project(), ID: id, Name: "Desk", Type: store.ClientPublic, RedirectURIs: []string{"https://wiki.example.com/back"},
		PostLogoutRedirectURIs: []string{}, Scopes: []string{}, RequirePKCE: true, RequireConsent: true,
		AccessTokenSeconds: 3600, IDTokenSeconds: 300, Revision: 1, CreatedAtMs: 1, UpdatedAtMs: 1,
	}))
	got, err := b.GetClient(b.ctx, "", id)
	require.NoError(t, err)
	assert.Equal(t, "Desk", got.Client.Name)
	changed, err := b.UpdateClient(b.ctx, "", id, 1, ownersWiki(func(r *Registration) { r.Scopes, r.Disabled = nil, true }))
	require.NoError(t, err)
	assert.True(t, changed.Client.Disabled)
}

func TestNamedBy(t *testing.T) {
	t.Parallel()
	lines := []identity.AppAccess{
		{WhoKind: WhoHuman, Who: "bob"},
		{WhoKind: WhoGroup, Who: "crew"},
		{WhoKind: WhoHuman, Who: "alice"},
		{WhoKind: WhoEveryone},
		{WhoKind: WhoHuman, Who: "bob", AppRole: "Editor"},
	}
	assert.Equal(t, []string{"alice", "bob"}, namedBy(lines, WhoHuman), "each once and in order, as they are locked")
	assert.Equal(t, []string{"crew"}, namedBy(lines, WhoGroup))
	assert.Empty(t, namedBy(nil, WhoHuman))
}

func TestServing(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		provider Provider
		fault    error
		on       bool
	}{
		"on":                            {provider: Provider{On: true, MaxAccessTokenSeconds: 900}, on: true},
		"off, by the host or a project": {provider: Provider{MaxAccessTokenSeconds: 900}},
		"settings that cannot be read":  {provider: Provider{On: true}, fault: errors.New("the settings cannot be read")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := New(Deps{Settings: &ownersSettings{provider: tt.provider, fault: tt.fault}}).serving(t.Context())
			switch {
			case tt.fault != nil:
				require.ErrorIs(t, err, tt.fault)
			case !tt.on:
				ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.provider, got)
				return
			}
			assert.Zero(t, got)
		})
	}
}
