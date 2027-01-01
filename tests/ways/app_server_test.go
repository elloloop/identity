//go:build e2e || load

package ways

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

// appAcme is a company, and a member of it who signed up and joined on a device of theirs.
func appAcme(w *World) (*Company, *Device) {
	w.T.Helper()
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := w.Person("alice@acme.example").SignUp()
	alice.Join(acme)
	return acme, alice
}

// appRemoves ends a person's place in a company.
func appRemoves(c *Company, who *Person) {
	c.w.T.Helper()
	Do(c.w, c.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: who.ID})
}

// appInTwoSteps has an app ask for two steps, whatever its owner's door asks for.
func appInTwoSteps(s *pb.OIDCClientSettings) { s.App.TwoSteps = true }

func TestLinesKeepTheirOrder(t *testing.T) {
	t.Parallel()
	everyone := func(role string) *pb.AppAccess {
		return &pb.AppAccess{Who: &pb.AppAccess_Everyone{Everyone: true}, AppRole: role}
	}
	group := &pb.AppAccess{Who: &pb.AppAccess_GroupId{GroupId: "on-call"}, AppRole: "Editor"}
	for name, c := range map[string]struct {
		allowing []Allowing
		want     []*pb.AppAccess
	}{
		"everyone":                        {[]Allowing{ToEveryone("Viewer")}, []*pb.AppAccess{everyone("Viewer")}},
		"a group first and then everyone": {[]Allowing{ToGroup("on-call", "Editor"), ToEveryone("Viewer")}, []*pb.AppAccess{group, everyone("Viewer")}},
		"a role, an account and a group": {
			[]Allowing{ToRole(identity.RoleAdmin, "Admin"), ToUser("u-1", ""), ToGroup("on-call", "Editor")},
			[]*pb.AppAccess{
				{Who: &pb.AppAccess_LeastRole{LeastRole: identity.RoleAdmin}, AppRole: "Admin"},
				{Who: &pb.AppAccess_UserId{UserId: "u-1"}}, group,
			},
		},
		"nobody":               {[]Allowing{ToEveryone("Viewer"), ToNobody}, []*pb.AppAccess{}},
		"nobody and then some": {[]Allowing{ToEveryone("Viewer"), ToNobody, ToGroup("on-call", "Editor")}, []*pb.AppAccess{group}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &pb.OIDCClientSettings{App: &pb.AppSettings{}}
			for _, change := range c.allowing {
				change(s)
			}
			Equal(t, "the lines of an app", s.GetApp().GetAccess(), c.want)
			assert.NotNil(t, s.GetApp().GetAccess(), "an app that names nobody must not be given a line for everyone")
		})
	}
}

func TestAddAppMakesAnAppThatOpens(t *testing.T) {
	t.Parallel()
	t.Run("of each kind", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		acme, alice := appAcme(w)
		admin := acme.Admin()
		for _, one := range []struct {
			name string
			kind pb.AppKind
		}{
			{"Wiki", pb.AppKind_APP_KIND_OIDC}, {"Expense Reports", pb.AppKind_APP_KIND_SAML}, {"Boards", pb.AppKind_APP_KIND_GATE},
		} {
			a := admin.AddApp(one.name, one.kind, ToEveryone("Reader"))
			assert.Contains(t, a.Server.URL, "https://"+appSlug(one.name)+".acme.example")
			in := alice.Open(a)
			assert.Equal(t, alice.Person.ID, in.User, one.name)
			assert.Equal(t, "alice@acme.example", in.Address, one.name)
			assert.Equal(t, "Reader", in.Role, one.name)
			assert.NotEqual(t, in.Session, in.Token, one.name)
			status, page := in.Loads()
			assert.Equal(t, http.StatusOK, status, one.name)
			assert.Contains(t, page, alice.Person.ID, one.name)
		}
		listed := Do(w, admin.ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients()
		require.Len(t, listed, 3)
		for _, one := range listed {
			assert.EqualValues(t, 1, one.GetStatus().GetOpenSessions(), one.GetSettings().GetName())
		}
	})
	t.Run("and no more than a company may have", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		admin := w.Company("Acme", w.Person("bob@acme.example"), "acme.example").Admin()
		most := settings.DefaultWays().TenantApps
		for i := range most {
			admin.AddApp(fmt.Sprintf("App %d", i+1), pb.AppKind_APP_KIND_OIDC)
		}
		own := productFails(t, w, func() { admin.AddApp("One more", pb.AppKind_APP_KIND_OIDC) })
		assert.Contains(t, own.told(), string(refusal.AppsTooMany))
	})
	t.Run("and none at an address without https", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		admin := w.Company("Acme", w.Person("bob@acme.example"), "acme.example").Admin()
		own := productFails(t, w, func() {
			admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, func(s *pb.OIDCClientSettings) {
				s.RedirectUris = []string{"http://wiki.acme.example/back"}
			})
		})
		assert.Contains(t, own.told(), string(refusal.AppSettingsInvalid))
	})
}

func TestAProductsAppOpensFromOnesOwnSpace(t *testing.T) {
	t.Parallel()
	w := New(t)
	a := w.Product.AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
	require.NotEmpty(t, a.Secret)
	listed := Do(w, w.Product.signedInOwner().ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: w.Product.ID})
	Equal(t, "the apps of a product", listed.GetClients(), []*pb.OIDCClient{a.Client})
	assert.NotContains(t, inWords(listed), a.Secret, "a secret is shown once")

	alice := w.Person("alice@example.com").SignUp()
	in := alice.Open(a)
	assert.Equal(t, alice.Person.ID, in.User)
	assert.Equal(t, "alice@example.com", in.Address)
	assert.Equal(t, "Viewer", in.Role)
	assert.Contains(t, a.Server.URL, "https://dashboards.harbour.example")
}

func TestOpenSignsInWithTheLogin(t *testing.T) {
	t.Parallel()
	for name, kind := range map[string]pb.AppKind{
		"an app that speaks OpenID Connect": pb.AppKind_APP_KIND_OIDC, "an app that speaks SAML": pb.AppKind_APP_KIND_SAML,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := New(t)
			acme, alice := appAcme(w)
			a := acme.Admin().AddApp("Wiki", kind)
			in := alice.Open(a)
			assert.Equal(t, "/", in.shown.Path)
			assert.Equal(t, 1, a.cameBack())
			assert.NotEmpty(t, in.said, "the app was told nothing of who came")
			again := alice.Open(a)
			assert.NotEqual(t, in.Session, again.Session, "the browser kept its cookie, and the app was not asked to sign in again")
			assert.Equal(t, 2, a.cameBack())
		})
	}
	t.Run("a missing step is proved", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		acme, alice := appAcme(w)
		a := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, appInTwoSteps)
		app := alice.MakeAuthenticator()
		w.Pass(time.Minute) // The app on her phone shows another code by then.
		assert.Equal(t, alice.Person.ID, alice.Open(a, app).User)

		plain := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)
		own := productFails(t, w, func() { alice.Open(plain, app) })
		assert.Contains(t, own.told(), "asked for no WAY_AUTHENTICATOR", "a key nobody asked for passed")
	})
	t.Run("a sign-in that is too old is made again", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		acme, alice := appAcme(w)
		a := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)
		w.Pass(time.Hour)
		own := productFails(t, w, func() { alice.Open(a) })
		assert.Contains(t, own.told(), "what is left to prove is: nothing")
		alice.Open(a, alice.Person.Code("alice@acme.example"))
	})
	t.Run("consent is given", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		a := w.Product.AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, func(s *pb.OIDCClientSettings) { s.RequireConsent = true })
		alice := w.Person("alice@example.com").SignUp()
		asked, err := alice.asksFor(a, "/reports")
		require.NoError(t, err)
		assert.True(t, asked.ready().GetConsentRequired())
		assert.Equal(t, "/reports", asked.opens().shown.Path)
	})
	t.Run("nobody is signed in", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		a := w.Product.AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC)
		alice := w.Person("alice@example.com").SignUp()
		phone := alice.Person.Device("Phone")
		own := productFails(t, w, func() { phone.Open(a) })
		assert.Contains(t, own.told(), "Dashboards did not open")
		assert.Zero(t, a.cameBack())
	})
}

func TestCannotOpenTellsTheAppNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme, alice := appAcme(w)
	admin := acme.Admin()

	forAdmins := admin.AddApp("Payroll", pb.AppKind_APP_KIND_OIDC, ToRole(identity.RoleAdmin, ""))
	shown := alice.CannotOpen(forAdmins)
	assert.False(t, shown.GetFits(), "a line fits a member, and the only one is for admins")
	assert.Equal(t, "Payroll", shown.GetClientName())

	forAll := admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)
	carol := w.Person("carol@example.com").SignUp()
	assert.Equal(t, pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER, carol.CannotOpen(forAll).GetDoor())

	inTwoSteps := admin.AddApp("Plans", pb.AppKind_APP_KIND_OIDC, appInTwoSteps)
	shown = alice.CannotOpen(inTwoSteps)
	assert.True(t, shown.GetFits())
	assert.NotEmpty(t, shown.GetSteps())

	own := productFails(t, w, func() { alice.CannotOpen(forAll) })
	assert.Contains(t, own.told(), "and must not")

	w.Pass(time.Hour)
	assert.NotEmpty(t, alice.CannotOpen(forAll).GetSteps(), "a sign-in that is too old, and nothing says what to prove")
	for _, a := range []*App{forAdmins, forAll, inTwoSteps} {
		assert.Zero(t, a.cameBack(), a.name())
		assert.Zero(t, a.callsTo(apps.TokenPath), a.name())
	}
}

func TestLoadsFollowsTheGatesAnswer(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme, alice := appAcme(w)
	admin := acme.Admin()
	boards := alice.Open(admin.AddApp("Boards", pb.AppKind_APP_KIND_GATE))
	wiki := alice.Open(admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC))
	loads := func(i *Inside, want int, ask ...func(*http.Request)) {
		t.Helper()
		status, _ := i.Loads(ask...)
		assert.Equal(t, want, status, i.App.name())
	}
	byScript := func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Accept", "application/json")
	}
	loads(boards, http.StatusOK)
	loads(boards, http.StatusOK, byScript)
	loads(wiki, http.StatusOK)

	appRemoves(acme, alice.Person)
	loads(wiki, http.StatusOK) // It was not told yet, and has a session of its own.
	w.Settle()
	loads(wiki, http.StatusFound)

	w.Pass(time.Minute + time.Second) // A gate asks again after a minute.
	loads(boards, http.StatusFound)
	loads(boards, http.StatusUnauthorized, byScript)
}

func TestRenewedAsksTheDoorAgain(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme, alice := appAcme(w)
	a := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, Untold)
	in := alice.Open(a)
	first := in.Renews
	require.NotEmpty(t, first)
	assert.Empty(t, in.Renewed(), "she is still a member")
	assert.NotEqual(t, first, in.Renews)
	assert.Empty(t, in.Renewed(), "the answer to the first renewal arrived, as this one shows")

	w.Pass(time.Minute + time.Second) // Two that renew at once may show the same token, so it is taken once more for a moment.
	got, err := in.renews(first)
	require.NoError(t, err)
	assert.Equal(t, "invalid_grant", got.Error, "a renewal token was taken twice")
	assert.Equal(t, "invalid_grant", in.Renewed(), "a token was used twice, and the session it belongs to goes on")

	in = alice.Open(a)
	assert.Empty(t, in.Renewed())
	appRemoves(acme, alice.Person)
	assert.Equal(t, "invalid_grant", in.Renewed(), "she has no place any more")
	status, _ := in.Loads()
	assert.Equal(t, http.StatusFound, status)

	told := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)
	own := productFails(t, w, func() { acme.Founder.Open(told).Renewed() })
	assert.Contains(t, own.told(), "Plans has no renewal token")
}

func TestToldChecksEveryNotice(t *testing.T) {
	t.Parallel()
	for name, kind := range map[string]pb.AppKind{
		"an app that speaks OpenID Connect": pb.AppKind_APP_KIND_OIDC, "an app that speaks SAML": pb.AppKind_APP_KIND_SAML,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := New(t)
			acme, alice := appAcme(w)
			a, other := acme.Admin().AddApp("Wiki", kind), acme.Admin().AddApp("Plans", kind)
			laptop := alice.Open(a)
			assert.Empty(t, a.Told())

			w.Pass(codeEvery)
			phone := alice.Person.Device("Phone")
			phone.SignIn(alice.Person.Code("alice@acme.example"))
			onPhone := phone.Open(a)
			appRemoves(acme, alice.Person)
			assert.ElementsMatch(t, []Notice{{laptop.Session, alice.Person.ID}, {onPhone.Session, alice.Person.ID}}, a.Told())
			assert.Empty(t, other.Told(), "nobody was inside")

			before := a.Server.Asked(appSignedOut)[0]
			assert.Equal(t, http.StatusForbidden, appResends(t, before, other))
			own := productFails(t, w, func() { other.Told() })
			if kind == pb.AppKind_APP_KIND_SAML { // Each knows the service by a name of its own.
				assert.Contains(t, own.told(), "it is no sign-out of the service's")
			} else {
				assert.Contains(t, own.told(), "it is for another app")
			}

			assert.Equal(t, http.StatusForbidden, appResends(t, before, a), "the app took one notice twice")
			own = productFails(t, w, func() { a.Told() })
			assert.Contains(t, own.told(), "with an id that came before")
		})
	}
}

// appResends posts what one app was told to another, or once more to the same, and returns the status of its answer.
func appResends(t *testing.T, told *http.Request, to *App) int {
	t.Helper()
	require.NoError(t, told.ParseForm())
	res, err := to.w.Outside.browser().PostForm(to.Server.URL+appSignedOut, told.PostForm)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res.StatusCode
}

func TestACompanysNonHumanEntersIt(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme, alice := appAcme(w)
	admin := acme.Admin()
	billing := admin.AddNonHuman("Billing")
	assert.Equal(t, acme.ID, billing.SignIn().Tenant)
	assert.Same(t, acme, billing.Company)
	assert.True(t, w.Product.WouldServe(billing.Access, acme.ID))

	alice.MakePasskey(alice.Name)
	alice.Recently()
	own := productFails(t, w, func() { alice.Enter(acme).AddNonHuman("Import") })
	assert.Contains(t, own.told(), "was refused", "a member brought theirs in, and only admins may")
	admin.SetRule(func(r *pb.TenantRule) {
		r.NonHuman = &pb.NonHumanRule{MayAdd: pb.NonHumanAdd_NON_HUMAN_ADD_MEMBERS, MaxKeyAgeSeconds: int64((90 * Day).Seconds())}
	})
	hers := alice.Enter(acme).AddNonHuman("Import")
	assert.Equal(t, acme.ID, hers.SignIn().Tenant)
	assert.Nil(t, hers.Company, "it is hers, and works at the company")

	_, asks := billing.newKey()
	asks.ExpiresAt = timestamppb.New(w.Clock.Now().Add(180 * Day))
	Refused(w, admin.AddNonHumanIdentityKey, asks, connect.CodeInvalidArgument, refusal.NonHumanInvalid)
}

func TestANonHumanOfSomebodysOwn(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme, alice := appAcme(w)
	alice.MakePasskey(alice.Name)
	n := alice.AddNonHuman("Reports")
	assert.Nil(t, n.Company)
	assert.NotEqual(t, alice.Person.ID, n.ID)
	assert.Empty(t, n.SignIn().Tenant)
	assert.True(t, w.Product.WouldServe(n.Access, ""))

	refused := n.TryTo(acme)
	require.NotNil(t, refused, "it signed in to a company it has no place in")
	assert.Equal(t, refusal.TenantNotMember, refused.Reason)
}

func TestANonHumanSignsIn(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	admin := acme.Admin()
	n := admin.AddNonHuman("Deploys")
	assert.Nil(t, n.Try())
	assert.Empty(t, n.Access, "a try keeps no token")
	assert.Equal(t, identity.ClaimNonHuman, n.SignIn().Kind)
	assert.NotEmpty(t, n.Access)

	Do(w, admin.RevokeNonHumanIdentityKey, &pb.RevokeNonHumanIdentityKeyRequest{NonHumanIdentityId: n.ID, KeyId: n.keys[0].ID})
	own := productFails(t, w, func() { n.SignIn() })
	assert.Contains(t, own.told(), "Deploys cannot sign in")
	n.AddKey(admin)
	assert.Len(t, n.keys, 2)
	n.SignIn()
}

func TestANonHumanIsRefused(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	admin := acme.Admin()
	n := admin.AddNonHuman("Deploys")
	refused := func(why refusal.Reason, got *Refusal) {
		t.Helper()
		require.NotNil(t, got, "it signed in, and must be refused for %s", why)
		assert.Equal(t, connect.CodeUnauthenticated, got.Code)
		assert.Equal(t, why, got.Reason)
	}

	once := n.asserts(acme)
	assert.Nil(t, n.shows(once))
	refused(refusal.Replayed, n.shows(once))

	admin.SetRule(func(r *pb.TenantRule) { r.NonHuman = &pb.NonHumanRule{Networks: []string{n.Network}} })
	assert.Nil(t, n.Try())
	usual := n.Network
	n.Network = w.newNetwork()
	refused(refusal.NonHumanNetwork, n.Try())
	n.Network = usual

	key, asks := n.newKey()
	asks.ExpiresAt = timestamppb.New(w.Clock.Now().Add(2 * time.Hour))
	n.keeps(key, Do(w, admin.AddNonHumanIdentityKey, asks).GetKey())
	assert.Nil(t, n.Try())
	w.Pass(2 * time.Hour)
	refused(refusal.KeyStopped, n.Try())
}
