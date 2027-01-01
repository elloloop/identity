//go:build e2e

package ways

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// attackApps are four apps: one of the product's that no line opens, one of the product's for a group, one of Acme's and
// one of Beta's.
type attackApps struct {
	*attackedMember
	// ada is one of the product's staff, and of the group that opens operations.
	ada                                    *Device
	unlisted, operations, dashboards, wiki *App
}

// newAttackApps adds them. Alice belongs to Acme and to Beta, and to no group.
func newAttackApps(t *testing.T) *attackApps {
	t.Helper()
	s := &attackApps{attackedMember: newAttackedMember(t, Set("oidc_provider.sign_in_max_age_seconds", 3600))}
	s.ada = s.w.Product.Staff(identity.RoleAdmin)
	group := appGroup(s.ada, nil, "Operations", s.ada.Person)
	s.unlisted = s.w.Product.AddApp("Unlisted", pb.AppKind_APP_KIND_OIDC, ToNobody)
	s.operations = s.w.Product.AddApp("Operations", pb.AppKind_APP_KIND_OIDC, ToGroup(group, "Viewer"))
	s.dashboards = s.acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
	s.wiki = s.beta.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	return s
}

// reader is a device of whoever reads Alice's mail at Acme, which signs in with a code from there.
func (s *attackApps) reader() *Device {
	s.w.T.Helper()
	s.w.Pass(codeEvery)
	d := s.mailbox.Device("Mail reader's")
	d.SignIn(s.mailbox.Code(s.work))
	return d
}

// attackAppShut has somebody ask for an app and say yes before they read the page, and once more after they read it.
// Neither gets them in, and the app hears of nothing.
func attackAppShut(d *Device, a *App, who string) {
	w := a.w
	w.T.Helper()
	before := a.cameBack()
	asked, err := d.asksFor(a, "/")
	if err != nil {
		w.T.Fatalf("%s asked for %s: %v", who, a.name(), err)
	}
	if _, refused := asked.decides(0, true); refused == nil {
		w.T.Errorf("%s opened %s without reading the page", who, a.name())
	}
	if shown, refused := asked.read(); refused == nil {
		if _, refused = asked.decides(shown.GetRevision(), true); refused == nil {
			w.T.Errorf("%s opened %s", who, a.name())
		}
	}
	Equal(w.T, "how often a browser came back to "+a.name()+" after "+who+" asked for it", a.cameBack(), before)
}

// attackAppsEach runs the parts of a story beside each other.
func attackAppsEach(t *testing.T, parts map[string]func(*testing.T)) {
	t.Helper()
	t.Parallel()
	for what, part := range parts {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			part(t)
		})
	}
}

// TestSomebodyOpensAnAppNoLineNames opens apps that nobody let them into.
func TestSomebodyOpensAnAppNoLineNames(t *testing.T) {
	attackAppsEach(t, map[string]func(*testing.T){
		"that was never theirs":             attackAppsNobodysLine,
		"that was theirs":                   attackAppsLostLine,
		"that was stopped":                  attackAppsStopped,
		"without a page":                    attackAppsNoPage,
		"with fewer steps than it asks for": attackAppsSteps,
	})
}

// attackAppsNobodysLine has everybody ask for every app. An app opens to those its lines name and to nobody else, not to
// whoever registered it. Whoever came in by Acme's mail opens what is Acme's, and nothing of the product's or of Beta's.
func attackAppsNobodysLine(t *testing.T) {
	s := newAttackApps(t)
	w := s.w
	for _, one := range []struct {
		who  string
		d    *Device
		into []*App
	}{
		{"Alice", s.laptop, []*App{s.dashboards, s.wiki}},
		{"Ada", s.ada, []*App{s.operations}},
		{"whoever reads Alice's mail at Acme", s.reader(), []*App{s.dashboards}},
		{"Fay, who is nowhere,", w.Person("fay@example.com").SignUp(), nil},
		{"somebody who is signed out", w.Person("nobody@example.com").Device("Phone"), nil},
		{"the product's owner, who registered two of them,", w.Product.signedInOwner(), nil},
	} {
		for _, a := range []*App{s.unlisted, s.operations, s.dashboards, s.wiki} {
			if slices.Contains(one.into, a) {
				one.d.Open(a)
				continue
			}
			attackAppShut(one.d, a, one.who)
		}
	}

	asked, err := s.laptop.asksFor(s.dashboards, "/")
	require.NoError(t, err)
	// A key takes a proof of the last minutes, and Bob's is older than that by now.
	if passkey, has := newestKey[*Passkey](s.acme.Founder.Person); has {
		s.acme.Founder.Renew()
		s.acme.Founder.Prove(passkey)
	}
	robot := s.acme.Admin().AddNonHuman("Deploys")
	robot.SignIn()
	before := s.dashboards.cameBack()
	if _, refused := Try(w, robot.Client.GetOIDCAuthorization, &pb.GetOIDCAuthorizationRequest{RequestId: asked.request}); refused == nil {
		t.Error("a non-human identity read the page of an app")
	}
	if _, refused := Try(w, robot.Client.DecideOIDCAuthorization, asked.decision(0, true)); refused == nil {
		t.Error("a non-human identity opened an app")
	}
	Equal(t, "how often a browser came back after a non-human identity said yes", s.dashboards.cameBack(), before)
}

// attackAppsLostLine opens an app by a group and by a role, and loses first the one and then the other.
func attackAppsLostLine(t *testing.T) {
	s := newAttackApps(t)
	onCall := appGroup(s.ada, s.acme, "On call", s.alice)
	rota := s.acme.Admin().AddApp("Rota", pb.AppKind_APP_KIND_OIDC, ToGroup(onCall, "Editor"), ToRole(identity.RoleAdmin, "Admin"))
	Equal(t, "what Alice is in the rota", s.laptop.Open(rota).Role, "Editor")
	appGroupMoves(s.acme, onCall, nil, []*Person{s.alice})
	attackAppShut(s.laptop, rota, "Alice, who left the group,")
	doorsGivesRole(s.acme.Admin(), s.alice, identity.RoleAdmin)
	Equal(t, "what Alice is in the rota as an admin", s.laptop.Open(rota).Role, "Admin")
	doorsGivesRole(s.acme.Admin(), s.alice, identity.RoleMember)
	attackAppShut(s.laptop, rota, "Alice, who is no admin any more,")
}

// attackAppsStopped asks for an app that its owner stopped while somebody was inside.
func attackAppsStopped(t *testing.T) {
	s := newAttackApps(t)
	in := s.laptop.Open(s.dashboards)
	s.dashboards.changed(s.acme.Admin(), func(o *pb.OIDCClientSettings) { o.Disabled = true })
	if answer, refused := s.dashboards.asksAbout(in.Session, s.laptop.Network); refused == nil && answer.GetOpen() {
		t.Error("somebody is inside an app that was stopped")
	}
	before := s.dashboards.cameBack()
	page := appFollows(t, s.laptop, s.dashboards, func(url.Values) {})
	Equal(t, "a request to decide about, for an app that was stopped", page.request, "")
	Equal(t, "whose page an app that was stopped ends on", page.at.Host, s.w.Product.Host)
	Equal(t, "how often a browser came back to an app that was stopped", s.dashboards.cameBack(), before)
}

// attackAppsNoPage asks for an app without a page to decide on. Nobody comes back to a company's app before the product
// knows them, so they are asked on a page all the same, and the app hears nothing meanwhile.
func attackAppsNoPage(t *testing.T) {
	s := newAttackApps(t)
	for who, d := range map[string]*Device{
		"Fay":                 s.w.Person("fay@example.com").SignUp(),
		"somebody signed out": s.w.Person("nobody@example.com").Device("Phone"),
	} {
		before, traded := s.dashboards.cameBack(), s.dashboards.callsTo(apps.TokenPath)
		page := appFollows(t, d, s.dashboards, func(query url.Values) { query.Set("prompt", "none") })
		if page.request == "" {
			t.Errorf("%s wants no page, and is not asked on one: %s", who, page.says())
		}
		Equal(t, "how often the browser of "+who+" came back to the app", s.dashboards.cameBack(), before)
		Equal(t, "codes the app got from "+who+" without a page", s.dashboards.callsTo(apps.TokenPath), traded)
	}
}

// attackAppsSteps asks for an app that wants two steps, and for one of a company whose door wants a passkey. A code from
// the mail is enough for neither, and what the app asks for never stands in for what the door asks for.
func attackAppsSteps(t *testing.T) {
	s := newAttackApps(t)
	reader := s.reader()
	s.dashboards.changed(s.acme.Admin(), func(o *pb.OIDCClientSettings) { o.App.TwoSteps = true })
	attackAppShut(reader, s.dashboards, "somebody with one step")
	s.laptop.Recently()
	s.laptop.Open(s.dashboards)
	s.dashboards.changed(s.acme.Admin(), func(o *pb.OIDCClientSettings) { o.App.TwoSteps = false })
	s.acme.Admin().SetRule(Members(Ways(pb.Way_WAY_PASSKEY)))
	attackAppShut(reader, s.dashboards, "somebody without the passkey that Acme wants")
}

// TestAnAppSessionOutlivesWhatOpenedIt keeps using an app after the right to it ended.
func TestAnAppSessionOutlivesWhatOpenedIt(t *testing.T) {
	attackAppsEach(t, map[string]func(*testing.T){
		"after each end":         attackAppsAfterEachEnd,
		"by a copied token":      attackAppsCopied,
		"past its hour":          attackAppsPastTheHour,
		"by a renewal meanwhile": attackAppsRenewedMeanwhile,
	})
}

// attackAppCopy is what somebody is told who holds a copy of all an app had: its renewal token, its token for the
// profile and the name of its session.
type attackAppCopy struct {
	Renewal, Profile string
	Status           int
	Inside           bool
}

// attackAppUses uses such a copy.
func attackAppUses(t *testing.T, in *Inside, renews, access string) attackAppCopy {
	t.Helper()
	got, err := in.renews(renews)
	require.NoError(t, err)
	status, text, err := in.App.profile(t.Context(), access)
	require.NoError(t, err)
	return attackAppCopy{Renewal: got.Error + ": " + got.Says, Profile: text, Status: status, Inside: appIsIn(in)}
}

// attackAppsAfterEachEnd has Mallory keep a copy of everything the dashboards had, and use it after the place at Acme
// ended in one way or another. The copy is worth nothing, and it does not say why.
func attackAppsAfterEachEnd(t *testing.T) {
	w := appWorld(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	dashboards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"), Untold)
	var first *attackAppCopy
	for _, end := range []struct {
		name string
		does func(*Device)
	}{
		{"removed", func(d *Device) {
			Do(w, acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: acme.ID, UserId: d.Person.ID})
		}},
		{"suspended", func(d *Device) {
			Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: d.Person.ID})
		}},
		{"over", func(d *Device) {
			Do(w, acme.Admin().SetMembershipEnd, &pb.SetMembershipEndRequest{
				TenantId: acme.ID, UserId: d.Person.ID, EndsAt: timestamppb.New(w.Clock.Now()),
			})
		}},
		{"out", func(d *Device) { d.SignOut() }},
		{"nowhere", func(d *Device) { Do(w, d.SignOutEverywhere, &pb.SignOutEverywhereRequest{}) }},
		{"careful", func(d *Device) { d.SetPassword("Four blue boats at anchor! 7") }},
		{"gone", func(d *Device) { Do(w, d.DeleteMyAccount, &pb.DeleteMyAccountRequest{}) }},
	} {
		d := appMember(acme, end.name+"@example.com", end.name+"@acme.example")
		in := d.Open(dashboards)
		d.Renew()
		d.Recently()
		end.does(d)
		got := attackAppUses(t, in, in.Renews, in.access)
		Equal(t, "that somebody is inside who is "+end.name, got.Inside, false)
		Equal(t, "the status of the profile of somebody who is "+end.name, got.Status, http.StatusUnauthorized)
		if first == nil {
			first = &got
		}
		Equal(t, "what a copy is told of somebody who is "+end.name, got, *first)
	}
}

// attackAppsCopied uses a renewal token that the app used already. Within a minute it is the app's own second try;
// after that, and once the app went on from its answer, it is somebody's copy, and the session ends for both.
func attackAppsCopied(t *testing.T) {
	s := newAttackApps(t)
	s.dashboards.changed(s.acme.Admin(), Untold)
	in := s.laptop.Open(s.dashboards)
	used := in.Renews
	Equal(t, "the error of the first renewal", in.Renewed(), "")
	again, err := in.renews(used)
	require.NoError(t, err)
	Equal(t, "the error of the same renewal at once again", again.Error, "")
	Equal(t, "the error of the next renewal", in.Renewed(), "")

	s.w.Pass(61 * time.Second)
	late, err := in.renews(used)
	require.NoError(t, err)
	Equal(t, "the error of a token that was used a while ago", late.Error, "invalid_grant")
	for what, token := range map[string]string{"the app's own token": in.Renews, "the token of its second try": again.Renews} {
		got, err := in.renews(token)
		require.NoError(t, err)
		Equal(t, "the error of "+what+" after a copy was used", got.Error, "invalid_grant")
	}
	Equal(t, "that Alice is inside after a copy was used", appIsIn(in), false)
	s.laptop.Renew()
	s.laptop.Works()
}

// attackAppsPastTheHour renews an app that lasts an hour until the hour is over. No renewal makes it longer.
func attackAppsPastTheHour(t *testing.T) {
	s := newAttackApps(t)
	s.dashboards.changed(s.acme.Admin(), Untold, appLasts(3600))
	in := s.laptop.Open(s.dashboards)
	for range 5 {
		s.w.Pass(11 * time.Minute)
		Equal(t, "the error of a renewal within the hour", in.Renewed(), "")
	}
	s.w.Pass(6 * time.Minute)
	Equal(t, "the error of a renewal after the hour", in.Renewed(), "invalid_grant")
	Equal(t, "that Alice is inside after the hour", appIsIn(in), false)
}

// attackAppsRenewedMeanwhile renews an app at the moment its person is removed. Whichever came first, nothing goes on.
func attackAppsRenewedMeanwhile(t *testing.T) {
	s := newAttackApps(t)
	w := s.w
	s.dashboards.changed(s.acme.Admin(), Untold)
	for i := range 6 {
		name := fmt.Sprintf("mallory%d", i)
		d := appMember(s.acme, name+"@example.com", name+"@acme.example")
		in := d.Open(s.dashboards)
		admin := s.acme.Admin()
		var got appTokens
		failed := AtOnce(w, 2, func(which int) error {
			if which == 0 {
				var err error
				got, err = in.renews(in.Renews)
				return err
			}
			if _, refused := Try(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{
				TenantId: s.acme.ID, UserId: d.Person.ID,
			}); refused != nil {
				return fmt.Errorf("the removal was refused: %s", raceWords(refused))
			}
			return nil
		})
		for _, err := range failed {
			require.NoError(t, err)
		}
		for _, token := range []string{in.Renews, got.Renews} {
			if token == "" {
				continue
			}
			later, err := in.renews(token)
			require.NoError(t, err)
			Equal(t, "the error of a renewal after the removal", later.Error, "invalid_grant")
		}
		Equal(t, "that somebody is inside after their removal", appIsIn(in), false)
	}
}

// TestAnAppAsksAboutAnotherAppsSession uses what one app has to learn about sessions elsewhere.
func TestAnAppAsksAboutAnotherAppsSession(t *testing.T) {
	t.Parallel()
	s := newAttackApps(t)
	w := s.w
	s.dashboards.changed(s.acme.Admin(), Untold)
	in, own := s.laptop.Open(s.dashboards), s.laptop.Open(s.wiki)
	lena := appMember(s.beta, "lena@example.com", "lena@beta.example")
	left := lena.Open(s.wiki)
	Do(w, s.beta.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.beta.ID, UserId: lena.Person.ID})
	Equal(t, "that Alice is inside the wiki", appIsIn(own), true)

	for what, session := range map[string]string{
		"a session of another app": in.Session, "a session that ended": left.Session, "a session that never was": randomHex(16),
	} {
		answer, refused := s.wiki.asksAbout(session, s.laptop.Network)
		if refused != nil {
			t.Errorf("the wiki asked about %s: %s", what, raceWords(refused))
			continue
		}
		Equal(t, "what the wiki learns of "+what, answer, &pb.CheckAppAccessResponse{})
	}

	// With the secret of another app it learns nothing at all, not even whether the session is there.
	secret := s.dashboards.known.Load().secret
	_, there := s.wiki.asksAboutWith(secret, own.Session, s.laptop.Network)
	_, none := s.wiki.asksAboutWith(secret, randomHex(16), s.laptop.Network)
	require.NotNil(t, there, "an app asked with the secret of another")
	require.NotNil(t, none, "an app asked with the secret of another")
	Equal(t, "why an app is refused that asks with the secret of another", there.Reason, refusal.CredentialRefused)
	if !there.Alike(none) {
		t.Error("a refusal says whether a session is there")
	}

	// Another app's renewal token brings nothing, and goes on where it belongs.
	taken, err := s.wiki.trades(t.Context(), url.Values{"grant_type": {"refresh_token"}, "refresh_token": {in.Renews}})
	require.NoError(t, err)
	Equal(t, "the error of a renewal token of another app", taken.Error, "invalid_grant")
	Equal(t, "the error of the app's own renewal after that", in.Renewed(), "")

	// What an app holds opens none of the calls a person makes, and what a person holds is no app's.
	as := w.client(w.Product.Host, oneHeader("Authorization", "Bearer "+in.access))
	for what, call := range map[string]func() *Refusal{
		"GetCurrentUser": func() *Refusal { _, r := Try(w, as.GetCurrentUser, &pb.GetCurrentUserRequest{}); return r },
		"ListIdentifiers": func() *Refusal {
			_, r := Try(w, as.ListIdentifiers, &pb.ListIdentifiersRequest{})
			return r
		},
		"ListMySessions": func() *Refusal { _, r := Try(w, as.ListMySessions, &pb.ListMySessionsRequest{}); return r },
		"RefreshToken": func() *Refusal {
			_, r := Try(w, as.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: in.Renews})
			return r
		},
	} {
		if refused := call(); refused == nil || refused.Code != connect.CodeUnauthenticated {
			t.Errorf("an app's token at %s brings: %s", what, raceWords(refused))
		}
	}
	s.laptop.Renew()
	status, text, err := s.dashboards.profile(t.Context(), s.laptop.Access)
	require.NoError(t, err)
	Equal(t, "the status of a profile for a person's own token", status, http.StatusUnauthorized)
	if strings.Contains(text, s.own) || strings.Contains(text, s.work) {
		t.Error("the refusal of a profile names the person")
	}
}

// attackAppPassing are the claims that are others each time: they say when, and which session.
var attackAppPassing = []string{"iat", "exp", "auth_time", "nonce", "sid", "jti", "at_hash", "nbf"}

// attackAppSaid is what an app was told of somebody, without what is another each time.
func attackAppSaid(in *Inside) map[string]any {
	said := maps.Clone(in.said)
	for _, name := range attackAppPassing {
		delete(said, name)
	}
	return said
}

// attackAppInside is what stands in a signed token, for whoever has it to read.
func attackAppInside(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return token
	}
	text, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return string(text)
}

// TestAnAppLearnsMoreThanItShould reads all that an app is told, to find who else somebody is.
func TestAnAppLearnsMoreThanItShould(t *testing.T) {
	t.Parallel()
	s := newAttackApps(t)
	w := s.w
	const number = "+15550123456"
	s.alice.NowReads(number)
	w.Pass(codeEvery)
	s.laptop.Recently()
	s.laptop.Add(s.alice.Code(number))
	appGroup(s.ada, s.acme, "On call", s.alice)
	appGroup(s.ada, s.beta, "Editors", s.alice)
	appGroup(s.ada, nil, "Testers", s.alice)
	status := w.Product.AddApp("Status", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))

	for _, one := range []struct {
		app     *App
		address string
		foreign []string
	}{
		{s.dashboards, s.work, []string{s.own, s.beta.ID, "Beta", "Editors", "Testers", number}},
		{s.wiki, s.own, []string{s.work, s.acme.ID, "Acme", "On call", "Testers", number}},
		{status, s.own, []string{s.work, s.acme.ID, s.beta.ID, "Acme", "Beta", "On call", "Editors", number}},
	} {
		in := s.laptop.Open(one.app)
		Equal(t, "the address "+one.app.name()+" knows Alice by", in.Address, one.address)
		_, profile, err := one.app.profile(t.Context(), in.access)
		require.NoError(t, err)
		said, err := json.Marshal(in.said)
		require.NoError(t, err)
		for what, text := range map[string]string{
			"the sign-in": string(said), "the profile": profile, "the token": attackAppInside(t, in.access),
		} {
			for _, word := range one.foreign {
				if strings.Contains(text, word) {
					t.Errorf("%s of %s has %q", what, one.app.name(), word)
				}
			}
		}
	}

	// An app that asks for more than it may gets what it may, or is refused before anybody is asked.
	plain := attackAppSaid(s.laptop.Open(s.dashboards))
	for what, change := range map[string]func(url.Values){
		"more scopes": func(query url.Values) { query.Set("scope", query.Get("scope")+" phone address everything") },
		"claims by name": func(query url.Values) {
			query.Set("claims", `{"id_token":{"phone_number":{"essential":true},"tenants":null}}`)
		},
		"somebody else": func(query url.Values) { query.Set("login_hint", "bob@acme.example") },
	} {
		page := appFollows(t, s.laptop, s.dashboards, change)
		for _, word := range []string{number, s.own, "Beta"} {
			if strings.Contains(page.text, word) {
				t.Errorf("the page of an app that asks for %s has %q", what, word)
			}
		}
		if page.request == "" {
			continue
		}
		asked := &appAsk{d: s.laptop, a: s.dashboards, b: s.laptop.browser(), request: page.request, at: page.at}
		Equal(t, "what an app is told that asks for "+what, attackAppSaid(asked.opens()), plain)
	}

	// The notice that somebody is out says which session, and nothing of the person but the id the app knows.
	Do(w, s.acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: s.acme.ID, UserId: s.alice.ID})
	if len(s.dashboards.Told()) == 0 {
		t.Error("the dashboards were not told that Alice is out")
	}
	for _, notice := range s.dashboards.Server.Asked(appSignedOut) {
		body, err := io.ReadAll(notice.Body)
		require.NoError(t, err)
		form, err := url.ParseQuery(string(body))
		require.NoError(t, err)
		text := attackAppInside(t, form.Get("logout_token"))
		for _, word := range []string{s.own, s.work, "Acme", "Beta", "removed", number} {
			if strings.Contains(text, word) {
				t.Errorf("the notice that somebody is out has %q", word)
			}
		}
	}
}

// TestAnAppIsUsedToShowAStrangerWords has Mallory give an app of his company a name that frightens, and send Alice the
// link. Nothing he typed is on the product's page in front of her, and her browser is not sent to him. Somebody of his
// own company sees the name as he typed it.
func TestAnAppIsUsedToShowAStrangerWords(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	const shouts = "Your account is locked, call 0800 1234"
	his := w.Company("Mallory and sons", w.Person("mallory@example.com"))
	trap := his.Admin().AddApp("Trap", pb.AppKind_APP_KIND_OIDC, ToNobody, appCalled(shouts))
	nothing := func(what, text string) {
		t.Helper()
		for _, word := range []string{shouts, "0800", "Mallory", his.ID, "zyxw"} {
			if strings.Contains(text, word) {
				t.Errorf("%s has %q", what, word)
			}
		}
	}
	alice := w.Person("alice@example.com").SignUp()
	nothing("what a stranger is told", inWords(alice.CannotOpen(trap)))
	out := w.Person("nobody@example.com").Device("Phone")
	nothing("the page for somebody who is signed out", appFollows(t, out, trap, func(url.Values) {}).text)

	for what, change := range map[string]func(url.Values){
		"a return address that is not registered": func(query url.Values) { query.Set("redirect_uri", "https://zyxw.example/back") },
		"a scope that does not exist":             func(query url.Values) { query.Set("scope", "openid zyxw") },
		"a state full of text":                    func(query url.Values) { query.Set("state", shouts) },
		"a nonce full of text":                    func(query url.Values) { query.Set("nonce", shouts) },
		"a hint full of text":                     func(query url.Values) { query.Set("login_hint", shouts) },
		"an answer that does not exist":           func(query url.Values) { query.Set("response_type", "zyxw") },
	} {
		before := trap.cameBack()
		page := appFollows(t, alice, trap, change)
		nothing("the page for "+what, page.text)
		Equal(t, "whose page "+what+" ends on", page.at.Host, w.Product.Host)
		Equal(t, "how often a browser was sent to the app for "+what, trap.cameBack(), before)
	}

	// Nor does a link that asks to be shown nothing, or to sign somebody out, lead a stranger to a company's address.
	// The project's own app is sent back to as ever.
	diary := w.Product.AddApp("Diary", pb.AppKind_APP_KIND_OIDC, ToNobody)
	silent := func(query url.Values) { query.Set("prompt", "none") }

	before := trap.cameBack()
	page := appFollows(t, out, trap, silent)
	Equal(t, "whose page a silent link in a tab ends on", page.at.Host, w.Product.Host)
	if page.request == "" {
		t.Errorf("a silent link in a tab does not ask a stranger who they are: it ends on %s", page.says())
	}
	nothing("the page for a silent link in a tab", page.text)
	Equal(t, "how often a browser was sent to the app for a silent link in a tab", trap.cameBack(), before)
	for what, asked := range map[string]struct {
		of    *App
		shown string
	}{
		"a silent link in a frame":                    {trap, "iframe"},
		"a silent link in a tab to the project's own": {diary, "document"},
	} {
		back := attackAppsSilent(t, out, asked.of, asked.shown)
		Equal(t, "where "+what+" goes back to", back.Scheme+"://"+back.Host+back.Path, asked.of.Server.URL+appBack)
		Equal(t, "what the app is told by "+what, back.Query().Get("error"), "login_required")
	}

	leaves := func(a *App) appPage {
		t.Helper()
		link := a.atService(apps.EndSessionPath) + "?" + url.Values{
			"client_id": {a.Client.GetClientId()}, "post_logout_redirect_uri": {a.Server.URL + appLeft},
		}.Encode()
		page, err := out.browser().opens(link)
		require.NoError(t, err)
		return page
	}
	gone := leaves(trap)
	Equal(t, "whose page a sign-out link for a company's app ends on", gone.at.Host, w.Product.Host)
	nothing("the page for a sign-out link", gone.text)
	gone = leaves(diary)
	Equal(t, "where a sign-out link for the project's own app ends", gone.at.Scheme+"://"+gone.at.Host+gone.at.Path,
		diary.Server.URL+appLeft)

	Equal(t, "the name of the app for somebody of its company", his.Founder.CannotOpen(trap).GetClientName(), shouts)
}

// attackAppsSilent opens a request of an app that asks to be shown nothing, in a tab ("document") or in a frame
// ("iframe"), and returns where the service sends the browser.
func attackAppsSilent(t *testing.T, d *Device, a *App, shown string) *url.URL {
	t.Helper()
	b := d.browser()
	r, err := b.asks(a.signInAt("/"), nil, nil)
	require.NoError(t, err)
	begun, err := b.sends(b.client, r)
	require.NoError(t, err)
	to, err := url.Parse(begun.header.Get("Location"))
	require.NoError(t, err)
	query := to.Query()
	query.Set("prompt", "none")
	to.RawQuery = query.Encode()
	r, err = b.asks(to.String(), nil, nil)
	require.NoError(t, err)
	r.Header.Set("Sec-Fetch-Dest", shown)
	answer, err := b.sends(b.client, r)
	require.NoError(t, err)
	back, err := url.Parse(answer.header.Get("Location"))
	require.NoError(t, err)
	return back
}

// TestAnAppIsAddedByTheWrongHands adds and changes apps of a company without the right to.
func TestAnAppIsAddedByTheWrongHands(t *testing.T) {
	attackAppsEach(t, map[string]func(*testing.T){
		"by those who may not":         attackAppsWrongHands,
		"with what is somebody else's": attackAppsWrongNames,
		"while somebody opens it":      attackAppsChangedMeanwhile,
	})
}

// attackAppsWrongHands has everybody but the right admin add, change and remove an app of Acme's. Nothing of Acme's is
// another afterwards.
func attackAppsWrongHands(t *testing.T) {
	s := newAttackApps(t)
	w := s.w
	_, payroll := s.acme.Admin().newApp("Payroll", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
	robot := s.acme.Admin().AddNonHuman("Deploys")
	robot.SignIn()
	for who, by := range map[string]Client{
		"an admin with the duty people": doorsAdmin(s.acme, "paula@acme.example", identity.DutyPeople).Enter(s.acme),
		"a member":                      s.laptop.Enter(s.acme),
		"a non-human identity":          robot.Client,
		"an owner of another company":   s.beta.Admin(),
		"somebody who is nowhere":       w.Person("fay@example.com").SignUp(),
		"somebody who is signed out":    w.Person("nobody@example.com").Device("Phone"),
	} {
		attackSpares(w, who+" at the apps of Acme", []string{s.dashboards.Client.GetClientId(), "Payroll"}, func() {
			for what, refused := range map[string]*Refusal{
				"added an app":   attackAppTries(w, by.SetTenantApp, appNew(s.acme, payroll)),
				"changed an app": attackAppTries(w, by.SetTenantApp, appChange(s.dashboards, appCalled("Payroll"))),
				"removed an app": attackAppTries(w, by.RemoveTenantApp, &pb.RemoveTenantAppRequest{
					TenantId: s.acme.ID, ClientId: s.dashboards.Client.GetClientId(),
				}),
			} {
				if refused == nil {
					t.Errorf("%s %s of Acme's", who, what)
				}
			}
		})
	}
	w.Pass(time.Hour)
	s.acme.Founder.Renew()
	Refused(w, s.acme.Founder.Enter(s.acme).SetTenantApp, appNew(s.acme, payroll), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
}

// attackAppTries makes a call and returns why it was refused, or nil.
func attackAppTries[Req, Res any](w *World, call Call[Req, Res], req *Req) *Refusal {
	w.T.Helper()
	_, refused := Try(w, call, req)
	return refused
}

// attackAppsWrongNames has the right admin name people, groups and addresses that are not Acme's.
func attackAppsWrongNames(t *testing.T) {
	s := newAttackApps(t)
	w := s.w
	editors := appGroup(s.ada, s.beta, "Editors", s.alice)
	testers := appGroup(s.ada, nil, "Testers", s.alice)
	returnsTo := func(address string) Allowing {
		return func(o *pb.OIDCClientSettings) { o.RedirectUris = append(slices.Clone(o.RedirectUris), address) }
	}
	refusals := map[string]*Refusal{}
	for what, change := range map[string]Allowing{
		"a group of Beta's":                     ToGroup(editors, "Viewer"),
		"a group of the product's":              ToGroup(testers, "Viewer"),
		"a group that is not there":             ToGroup(randomHex(16), "Viewer"),
		"somebody who is not at Acme":           ToUser(s.beta.Founder.Person.ID, "Viewer"),
		"somebody who is not there":             ToUser(randomHex(16), "Viewer"),
		"a return to the product's own sign-in": returnsTo("https://" + w.Product.Host + "/auth/oidc"),
		"a return without encryption":           returnsTo("http://files.acme.example/back"),
		"a return to any host":                  returnsTo("https://*.acme.example/back"),
		"a return to a script":                  returnsTo("javascript:alert(1)"),
		"a sign-out address on another host": func(o *pb.OIDCClientSettings) {
			o.App.SignOutUrl = "https://10.0.0.5/signed-out"
		},
	} {
		refused := attackAppTries(w, s.acme.Admin().SetTenantApp, appChange(s.dashboards, change))
		if refused == nil {
			t.Errorf("an app of Acme's names %s", what)
			continue
		}
		Equal(t, "the code for "+what, refused.Code, connect.CodeInvalidArgument)
		refusals[what] = refused
	}
	for one, other := range map[string]string{
		"a group of Beta's": "a group that is not there", "a group of the product's": "a group that is not there",
		"somebody who is not at Acme": "somebody who is not there",
	} {
		if refusals[one] != nil && refusals[other] != nil && !refusals[one].Alike(refusals[other]) {
			t.Errorf("Acme's admin can tell %s from %s", one, other)
		}
	}
	s.laptop.Open(s.dashboards)
}

// attackAppsChangedMeanwhile has the app move to another return address while the page that asks Alice is open. Her yes
// sends no code to the old one.
func attackAppsChangedMeanwhile(t *testing.T) {
	s := newAttackApps(t)
	asked, err := s.laptop.asksFor(s.dashboards, "/")
	require.NoError(t, err)
	shown := asked.ready()
	before := s.dashboards.cameBack()
	s.dashboards.changed(s.acme.Admin(), func(o *pb.OIDCClientSettings) {
		o.RedirectUris = []string{s.dashboards.Server.URL + "/elsewhere"}
	})
	if _, refused := asked.decides(shown.GetRevision(), true); refused == nil {
		t.Error("a code goes to a return address that the app does not have any more")
	}
	Equal(t, "how often a browser came back to the old address", s.dashboards.cameBack(), before)
}

// attackAppInward writes addresses inside the service's own network in every way there is. Those with a port lead to one
// that is open there.
func attackAppInward(w *World) (addresses map[string]string, inside *programAttackInside) {
	w.T.Helper()
	names := programAttackLeads(w)
	inside = newProgramAttackInside(w)
	names.lead("inside.mallory.example", "127.0.0.1")
	names.lead("metadata.mallory.example", "169.254.169.254")
	names.lead("turns.mallory.example", w.Outside.Allowed[0].Addr().String(), "127.0.0.1")
	return map[string]string{
		"the machine itself":             "https://127.0.0.1:" + inside.port,
		"the machine itself, by IPv6":    "https://[::1]:" + inside.port,
		"IPv4 written as IPv6":           "https://[::ffff:127.0.0.1]:" + inside.port,
		"an address as one number":       "https://2130706433:" + inside.port,
		"an address that is cut short":   "https://127.1:" + inside.port,
		"an address in octal numbers":    "https://0177.0.0.1:" + inside.port,
		"the address of no machine":      "https://0.0.0.0:" + inside.port,
		"a private address":              "https://10.0.0.5",
		"where a cloud keeps its keys":   "https://169.254.169.254",
		"a name that leads inside":       "https://inside.mallory.example:" + inside.port,
		"a name for a cloud's keys":      "https://metadata.mallory.example",
		"a name that turns inside later": "https://turns.mallory.example:" + inside.port,
	}, inside
}

// TestTheServiceIsSentToFetchWhatIsPrivate gives the service an address of its own network wherever it fetches or sends.
func TestTheServiceIsSentToFetchWhatIsPrivate(t *testing.T) {
	attackAppsEach(t, map[string]func(*testing.T){
		"by a company's sign-in":   attackPrivateSignIn,
		"by a webhook":             attackPrivateWebhook,
		"by an app's sign-out":     attackPrivateSignOut,
		"by what a server answers": attackPrivateAnswers,
	})
}

// attackMallorys is a company of Mallory's with a domain, and what he saves to set up its sign-in.
func attackMallorys(w *World) (*Company, *pb.SetSignInConnectionRequest) {
	w.T.Helper()
	his := w.Company("Mallory and sons", w.Person("mallory@mallory.example"), "mallory.example")
	return his, connectionSaving(his.signIn(false), connectionDomain(his.Admin(), "mallory.example"))
}

// attackPrivateSignIn names such an address as the issuer and as the metadata of a company's sign-in. He is refused, and
// is not told whether something answers there.
func attackPrivateSignIn(t *testing.T) {
	w := New(t)
	his, saving := attackMallorys(w)
	addresses, inside := attackAppInward(w)
	said := map[string]map[string]*Refusal{"issuer": {}, "metadata": {}}
	for what, address := range addresses {
		byIssuer, byMetadata := proto.CloneOf(saving), proto.CloneOf(saving)
		byIssuer.GetConnection().GetOidc().Issuer = address
		byMetadata.GetConnection().Provider = &pb.SignInConnection_Saml{Saml: &pb.SamlConnection{MetadataUrl: address + "/metadata"}}
		for place, asks := range map[string]*pb.SetSignInConnectionRequest{"issuer": byIssuer, "metadata": byMetadata} {
			refused := attackAppTries(w, his.Admin().SetSignInConnection, asks)
			if refused == nil {
				t.Errorf("a company's sign-in has %s as its %s", what, place)
				continue
			}
			said[place][what] = refused
		}
	}
	for place, refusals := range said {
		open, none := refusals["the machine itself"], refusals["a private address"]
		if open != nil && none != nil {
			Equal(t, "why an open port is refused as the "+place, open.Reason, none.Reason)
			Equal(t, "the code an open port is refused with as the "+place, open.Code, none.Code)
		}
	}
	Equal(t, "how often somebody came to the port inside", inside.came.Load(), int64(0))
}

// attackPrivateWebhook has a product's events sent to such an address. Where it is taken at first, nothing is sent.
func attackPrivateWebhook(t *testing.T) {
	w := New(t)
	addresses, inside := attackAppInward(w)
	for _, address := range addresses {
		attackAppTries(w, w.Product.signedInOwner().CreateProjectWebhookSubscription, &pb.CreateProjectWebhookSubscriptionRequest{
			ProjectId: w.Product.ID, Url: address + "/in", EventTypes: []string{"member.joined"},
		})
	}
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	appMember(acme, "alice@example.com", "alice@acme.example")
	for range 3 { // Whatever could not be sent is tried again.
		w.Pass(time.Hour)
	}
	Equal(t, "how often an event came to the port inside", inside.came.Load(), int64(0))
}

// attackPrivateSignOut has an app move to such an address while somebody is inside, and then ends what they opened.
func attackPrivateSignOut(t *testing.T) {
	s := newAttackApps(t)
	w := s.w
	addresses, inside := attackAppInward(w)
	moved := 0
	for what, address := range addresses {
		moved++ // Each app has a server of its own, by its name.
		app := s.acme.Admin().AddApp("Moves "+strconv.Itoa(moved), pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
		s.laptop.Recently() // An hour went by since the app before.
		s.laptop.Open(app)
		attackAppTries(w, s.acme.Admin().SetTenantApp, appChange(app, func(o *pb.OIDCClientSettings) {
			o.RedirectUris = append(slices.Clone(o.RedirectUris), address+"/back")
			o.App.SignOutUrl = address + "/signed-out"
		}))
		Do(w, s.acme.Admin().RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: s.acme.ID, ClientId: app.Client.GetClientId()})
		w.Pass(time.Hour)
		if inside.came.Load() != 0 {
			t.Fatalf("a sign-out was told to %s", what)
		}
	}
}

// attackPrivateAnswers has a server of Mallory's answer the service with a way inside, with an answer that never ends,
// with one that comes a byte at a time, and with something nobody may read. The service follows nowhere, stops reading,
// and repeats nothing.
func attackPrivateAnswers(t *testing.T) {
	const hidden = "the inside of another service"
	w := New(t)
	his, saving := attackMallorys(w)
	_, inside := attackAppInward(w)
	elsewhere := w.Outside.Serve("elsewhere.mallory.example", http.NotFoundHandler())
	var wrote atomic.Int64
	for what, answers := range map[string]http.HandlerFunc{
		"leads inside": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://127.0.0.1:"+inside.port+"/", http.StatusFound)
		},
		"leads elsewhere": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, elsewhere.URL+"/found", http.StatusFound)
		},
		"never ends": func(rw http.ResponseWriter, r *http.Request) {
			for block := bytes.Repeat([]byte(" "), 1<<16); r.Context().Err() == nil; {
				n, err := rw.Write(block)
				if wrote.Add(int64(n)); err != nil {
					return
				}
			}
		},
		"comes a byte at a time": func(rw http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := io.WriteString(rw, " "); err != nil {
					return
				}
				if f, can := rw.(http.Flusher); can {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(100 * time.Millisecond):
				}
			}
		},
		"is a failure with words": func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(rw, hidden)
		},
	} {
		asks := proto.CloneOf(saving)
		asks.GetConnection().GetOidc().Issuer = w.Outside.Serve("answers-"+randomHex(4)+".mallory.example", answers).URL
		refused := attackAppTries(w, his.Admin().SetSignInConnection, asks)
		if refused == nil {
			t.Errorf("a company's sign-in was saved though its server's answer %s", what)
			continue
		}
		if strings.Contains(refused.Says+inWords(refused.Detail), hidden) {
			t.Errorf("a refusal repeats what a server answered")
		}
	}
	if most := int64(32 << 20); wrote.Load() > most {
		t.Errorf("the service read %d bytes of an answer without an end", wrote.Load())
	}
	Equal(t, "how often the service followed a server elsewhere", len(elsewhere.Asked("/found")), 0)
	Equal(t, "how often the service followed a server inside", inside.came.Load(), int64(0))
}
