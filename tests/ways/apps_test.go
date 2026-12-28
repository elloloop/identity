//go:build e2e

package ways

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/pkg/samlidp"
)

// appWorld is a product whose apps take a sign-in of the last hour, so minutes may pass between two openings.
func appWorld(t *testing.T, options ...Option) *World {
	t.Helper()
	return New(t, append([]Option{Set("oidc_provider.sign_in_max_age_seconds", 3600)}, options...)...)
}

// appMember is somebody with an account of their own, who belongs to a company by the address it gave them.
func appMember(c *Company, own, work string, inviting ...Inviting) *Device {
	c.w.T.Helper()
	d := c.product.Person(own, work).SignUp()
	doorsJoins(c.Admin(), d, work, inviting...)
	return d
}

// appPasskey gives somebody a passkey, for which they prove themselves again where that is a while ago.
func appPasskey(d *Device) *Passkey {
	d.w.T.Helper()
	d.Recently()
	return d.MakePasskey("Laptop")
}

// appGroup makes a group and puts people in it: one of a company, which its own admin makes, or one of the product where
// of is nil, which admin makes.
func appGroup(admin *Device, of *Company, name string, who ...*Person) string {
	admin.w.T.Helper()
	ids := make([]string, len(who))
	for i, one := range who {
		ids[i] = one.ID
	}
	if of != nil {
		inside := of.Admin()
		id := Do(admin.w, inside.SetTenantGroup, &pb.SetTenantGroupRequest{
			TenantId: of.ID, Name: name, ClientRequestId: randomHex(16),
		}).GetGroup().GetGroupId()
		if len(ids) > 0 {
			Do(admin.w, inside.ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{TenantId: of.ID, GroupId: id, AddUserIds: ids})
		}
		return id
	}
	admin.Recently()
	id := Do(admin.w, admin.CreateGroup, &pb.CreateGroupRequest{Name: name}).GetGroup().GetId()
	for _, one := range ids {
		Do(admin.w, admin.AddGroupMember, &pb.AddGroupMemberRequest{GroupId: id, UserId: one})
	}
	return id
}

// appGroupMoves puts people into a company's group or takes them out, as the company's admin does.
func appGroupMoves(of *Company, group string, in, out []*Person) {
	of.w.T.Helper()
	ids := func(who []*Person) (all []string) {
		for _, one := range who {
			all = append(all, one.ID)
		}
		return all
	}
	Do(of.w, of.Admin().ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{
		TenantId: of.ID, GroupId: group, AddUserIds: ids(in), RemoveUserIds: ids(out),
	})
}

// appLasts sets how long one opening of an app lasts.
func appLasts(seconds int32) Allowing {
	return func(s *pb.OIDCClientSettings) { s.App.SessionSeconds = seconds }
}

// appCalled gives an app another name.
func appCalled(name string) Allowing {
	return func(s *pb.OIDCClientSettings) { s.Name = name }
}

// appFollows begins a sign-in at an app, changes what the app asks the service for on the way, as a browser may, and
// returns the page the browser ends at.
func appFollows(t *testing.T, d *Device, a *App, change func(url.Values)) appPage {
	t.Helper()
	b := d.browser()
	r, err := b.asks(a.signInAt("/"), nil, nil)
	require.NoError(t, err)
	begun, err := b.sends(b.client, r)
	require.NoError(t, err)
	to, err := url.Parse(begun.header.Get("Location"))
	require.NoError(t, err)
	query := to.Query()
	change(query)
	to.RawQuery = query.Encode()
	page, err := b.opens(to.String())
	require.NoError(t, err)
	return page
}

// appIsIn asks the service, as the app itself does, whether somebody is still inside it.
func appIsIn(in *Inside) bool {
	in.App.w.T.Helper()
	answer, refused := in.App.asksAbout(in.Session, in.Device.Network)
	if refused != nil {
		in.App.w.T.Fatalf("%s asked whether somebody is inside: %v, %s (%s)", in.App.name(), refused.Code, refused.Says, refused.Reason)
	}
	return answer.GetOpen()
}

// appStatus is the status an app answers with when it is asked for a page by somebody who was let in: 200, or 302 once
// they have to sign in again.
func appStatus(in *Inside) int {
	in.App.w.T.Helper()
	status, _ := in.Loads()
	return status
}

// appHeardOf checks that an app was told of the end of these sessions and of no other since it was added.
func appHeardOf(t *testing.T, a *App, ended ...*Inside) {
	t.Helper()
	want := make([]Notice, len(ended))
	for i, in := range ended {
		want[i] = Notice{Session: in.Session, User: in.User}
	}
	bySession := func(one, other Notice) int { return cmp.Compare(one.Session, other.Session) }
	Equal(t, "the sessions "+a.name()+" was told the end of",
		slices.SortedFunc(slices.Values(a.Told()), bySession), slices.SortedFunc(slices.Values(want), bySession))
}

// appListed is an app as a list of apps shows it.
func appListed(t *testing.T, listed []*pb.OIDCClient, a *App) *pb.OIDCClient {
	t.Helper()
	at := slices.IndexFunc(listed, func(one *pb.OIDCClient) bool { return one.GetClientId() == a.Client.GetClientId() })
	if at < 0 {
		t.Fatalf("%s is not on the list: %s", a.name(), inWords(listed))
	}
	return listed[at]
}

// appOfCompany is an app as its company's own list shows it.
func appOfCompany(t *testing.T, a *App) *pb.OIDCClient {
	t.Helper()
	listed := Do(a.w, a.Company.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: a.Company.ID}).GetClients()
	return appListed(t, listed, a)
}

// appOfProduct is an app as the product's own list shows it.
func appOfProduct(t *testing.T, a *App) *pb.OIDCClient {
	t.Helper()
	listed := Do(a.w, a.product.signedInOwner().ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: a.product.ID})
	return appListed(t, listed.GetClients(), a)
}

// appNames are the names of the apps on a list, in its order.
func appNames(listed []*pb.OIDCClient) []string {
	names := make([]string, len(listed))
	for i, one := range listed {
		names[i] = one.GetSettings().GetName()
	}
	return names
}

// appOnlyOne checks that of several calls at the same moment one was done, and that each other was refused like this.
func appOnlyOne(t *testing.T, what string, answers []*Refusal, code connect.Code, reason refusal.Reason) {
	t.Helper()
	done := 0
	for _, refused := range answers {
		if refused == nil {
			done++
			continue
		}
		Equal(t, "the code that refused another of "+what, refused.Code, code)
		Equal(t, "the reason that refused another of "+what, refused.Reason, reason)
	}
	Equal(t, "how many of "+what+" were done", done, 1)
}

// appChange is a call that saves other settings of a company's app, as its admin sends it.
func appChange(a *App, allowing ...Allowing) *pb.SetTenantAppRequest {
	return &pb.SetTenantAppRequest{
		TenantId: a.Company.ID, ClientId: a.Client.GetClientId(), ExpectedRevision: a.Client.GetRevision(), Settings: a.asSet(allowing...),
	}
}

// appNew is a call that adds an app to a company.
func appNew(c *Company, settings *pb.OIDCClientSettings) *pb.SetTenantAppRequest {
	return &pb.SetTenantAppRequest{
		TenantId: c.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings, ClientRequestId: randomHex(16),
	}
}

// TestAProductsOwnerAddsAnApp registers an app that nobody opens until a line says who.
func TestAProductsOwnerAddsAnApp(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	ada := harbour.Staff(identity.RoleAdmin)
	omar := w.Person("omar@example.com").SignUp()
	omar.Prove(appPasskey(omar))
	vera := w.Person("vera@example.com").SignUp()
	pat := w.Person("pat@example.com").SignUp()
	pat.Prove(appPasskey(pat))
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	acmes := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)

	// The owner registers the dashboards with the address they come back to, and names nobody yet.
	dashboards, first := harbour.newApp(nil, "Dashboards", pb.AppKind_APP_KIND_OIDC, []Allowing{ToNobody})
	register := &pb.CreateProjectOIDCClientRequest{
		ProjectId: harbour.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: first,
	}
	made := Do(w, harbour.signedInOwner().CreateProjectOIDCClient, register)
	dashboards.registered(made.GetClient(), made.GetClientSecret())
	Equal(t, "the revision of a new app", made.GetClient().GetRevision(), int64(1))

	// No line, nobody: not even the product's own admin gets in, and the app does not learn that she tried.
	shown := ada.CannotOpen(dashboards)
	Equal(t, "the name of an app that is not open to her", shown.GetClientName(), "Dashboards")
	Equal(t, "that a line fits her", shown.GetFits(), false)
	Equal(t, "what the door says", shown.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED)
	Asks(t, shown.GetSteps())
	Equal(t, "tokens the app asked for", dashboards.callsTo(apps.TokenPath), 0)

	// Whoever is an admin is Admin there, whoever is on call is Editor, and the rest of the staff are Viewers.
	onCall := appGroup(ada, nil, "On call", ada.Person, omar.Person)
	staff := appGroup(ada, nil, "Staff", ada.Person, omar.Person, vera.Person)
	saves := func(allowing ...Allowing) *pb.UpdateProjectOIDCClientRequest {
		return &pb.UpdateProjectOIDCClientRequest{
			ProjectId: harbour.ID, ClientId: dashboards.Client.GetClientId(), ExpectedRevision: dashboards.Client.GetRevision(),
			Settings: dashboards.asSet(allowing...),
		}
	}
	Refused(w, harbour.signedInOwner().UpdateProjectOIDCClient, saves(ToNobody, ToGroup(identity.NewID(), "Editor")),
		connect.CodeInvalidArgument, refusal.AppLineInvalid)
	saved := dashboards.changed(harbour.signedInOwner().Client,
		ToNobody, ToRole(identity.RoleAdmin, "Admin"), ToGroup(onCall, "Editor"), ToGroup(staff, "Viewer"), appInTwoSteps, appLasts(3600))
	Equal(t, "the revision after a change", saved.GetRevision(), int64(2))
	Equal(t, "the lines, in the order she gave them", saved.GetSettings().GetApp().GetAccess(), []*pb.AppAccess{
		{Who: &pb.AppAccess_LeastRole{LeastRole: identity.RoleAdmin}, AppRole: "Admin"},
		{Who: &pb.AppAccess_GroupId{GroupId: onCall}, AppRole: "Editor"},
		{Who: &pb.AppAccess_GroupId{GroupId: staff}, AppRole: "Viewer"},
	})

	// The first line that fits decides. Ada stands in all three, Omar in two, and Vera in the last.
	adas, omars := ada.Open(dashboards), omar.Open(dashboards)
	Equal(t, "an admin who is on call too", adas.Role, "Admin")
	Equal(t, "somebody on call", omars.Role, "Editor")
	missing := vera.CannotOpen(dashboards)
	Equal(t, "that a line fits one of the staff", missing.GetFits(), true)
	Asks(t, missing.GetSteps(), pb.Way_WAY_PASSKEY)
	veras := vera.Open(dashboards, appPasskey(vera))
	Equal(t, "one of the staff", veras.Role, "Viewer")
	shown = pat.CannotOpen(dashboards)
	Equal(t, "that a line fits somebody who is no staff", shown.GetFits(), false)
	Asks(t, shown.GetSteps())

	// A changed line puts everybody out, and the app is told. Each opens it again with nothing more to prove.
	dashboards.changed(harbour.signedInOwner().Client,
		ToNobody, ToRole(identity.RoleAdmin, "Admin"), ToGroup(onCall, "Editor"), ToGroup(staff, "Reader"))
	appHeardOf(t, dashboards, adas, omars, veras)
	for _, in := range []*Inside{adas, omars, veras} {
		Equal(t, "a page for somebody the change put out", appStatus(in), http.StatusFound)
	}
	ended := []*Inside{adas, omars, veras}
	adas, omars, veras = ada.Open(dashboards), omar.Open(dashboards), vera.Open(dashboards)
	Equal(t, "one of the staff after the change", veras.Role, "Reader")

	// A new secret puts nobody out. The old one is worth nothing from that moment, and uses up nobody's code.
	old := dashboards.Secret
	rotated := Do(w, harbour.signedInOwner().RotateProjectOIDCClientSecret, &pb.RotateProjectOIDCClientSecretRequest{
		ProjectId: harbour.ID, ClientId: dashboards.Client.GetClientId(), ExpectedRevision: dashboards.Client.GetRevision(),
	})
	dashboards.takes(rotated.GetClient(), rotated.GetClientSecret())
	if dashboards.Secret == old {
		t.Error("the new secret is the old one")
	}
	for _, in := range []*Inside{adas, omars, veras} {
		Equal(t, "that somebody is inside after a new secret", appIsIn(in), true)
		Equal(t, "a page after a new secret", appStatus(in), http.StatusOK)
	}
	appHeardOf(t, dashboards, ended...)
	_, refused := dashboards.asksAboutWith(old, adas.Session, ada.Network)
	require.NotNil(t, refused, "a question with the old secret was answered")
	Equal(t, "the reason the old secret is refused with", refused.Reason, refusal.CredentialRefused)
	asked, err := vera.asksFor(dashboards, "/")
	require.NoError(t, err)
	to, refused := asked.decides(asked.ready().GetRevision(), true)
	require.Nil(t, refused)
	grant, err := asked.trade(to)
	require.NoError(t, err)
	got, err := dashboards.tradesWith(t.Context(), old, grant)
	require.NoError(t, err)
	Equal(t, "a trade with the old secret", got.Error, "invalid_client")
	ended = append(ended, veras)
	veras, err = asked.lands(to)
	require.NoError(t, err)
	Equal(t, "who came in with the new secret", veras.User, vera.Person.ID)
	appHeardOf(t, dashboards, ended...)

	// The product's list has its own app, how many are inside and how it hears of the end of a session. It has no
	// secret in it, and no company's app.
	listed := Do(w, harbour.signedInOwner().ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: harbour.ID}).GetClients()
	Equal(t, "the apps on the product's list", appNames(listed), []string{"Dashboards"})
	Equal(t, "the settings on the list", listed[0].GetSettings(), dashboards.Client.GetSettings())
	Equal(t, "how the app is doing", listed[0].GetStatus(), &pb.AppStatus{OpenSessions: 3, ClosesBy: apps.ClosesTold})
	for _, secret := range []string{old, dashboards.Secret, acmes.Secret} {
		if strings.Contains(inWords(listed), secret) {
			t.Error("the list of the product's apps shows a secret")
		}
	}

	// A return address that is one letter off is refused before anybody is asked anything: the browser stays on a page
	// of the product's, which repeats nothing of the link.
	before := dashboards.cameBack()
	page := appFollows(t, pat, dashboards, func(query url.Values) { query.Set("redirect_uri", dashboards.Server.URL+"/bxck") })
	Equal(t, "whose page it ends on", page.at.Host, harbour.Host)
	Equal(t, "the status of that page", page.status, http.StatusBadRequest)
	Equal(t, "a request to decide about", page.request, "")
	for _, word := range []string{"bxck", dashboards.Server.Name, "Dashboards", dashboards.Client.GetClientId()} {
		if strings.Contains(page.text, word) {
			t.Errorf("the page repeats %q", word)
		}
	}
	Equal(t, "browsers that came back to the app", dashboards.cameBack(), before)

	// Vera is of the staff and no admin. She opens the app, and neither reads nor changes how it is set up.
	vera.Renew()
	Refused(w, vera.ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: harbour.ID},
		connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, vera.UpdateProjectOIDCClient, saves(ToEveryone("Admin")), connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, vera.CreateProjectOIDCClient, register, connect.CodePermissionDenied, refusal.CallerProjectRole)
	Refused(w, vera.RotateProjectOIDCClientSecret, &pb.RotateProjectOIDCClientSecretRequest{
		ProjectId: harbour.ID, ClientId: dashboards.Client.GetClientId(), ExpectedRevision: dashboards.Client.GetRevision(),
	}, connect.CodePermissionDenied, refusal.CallerProjectRole)

	// Two saves of the same revision at once: one is kept, and the other has to read the app again.
	owner := harbour.signedInOwner()
	both := []*pb.UpdateProjectOIDCClientRequest{saves(appCalled("Dashboards one")), saves(appCalled("Dashboards two"))}
	appOnlyOne(t, "two saves at once", AtOnce(w, len(both), func(i int) *Refusal {
		_, refused := Try(w, owner.UpdateProjectOIDCClient, both[i])
		return refused
	}), connect.CodeAborted, refusal.AppRevisionStale)
	was := dashboards.Client.GetRevision()
	dashboards.takes(appOfProduct(t, dashboards), "")
	Equal(t, "the revision after two saves at once", dashboards.Client.GetRevision(), was+1)

	// An hour later the owner's own sign-in is too old for a change, and she reads the list all the same.
	w.Pass(time.Hour)
	owner.Renew()
	Do(w, owner.ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: harbour.ID})
	Refused(w, owner.CreateProjectOIDCClient, register, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	late := Refused(w, owner.UpdateProjectOIDCClient, saves(ToEveryone("Admin")), connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	if len(late.Steps()) == 0 {
		t.Error("the owner is not told what to prove again")
	}
	Equal(t, "the revision after a refused change", appOfProduct(t, dashboards).GetRevision(), was+1)
}

// TestACompanyAddsAnAppOfItsOwn adds an app that only its own door opens.
func TestACompanyAddsAnAppOfItsOwn(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	ada := harbour.Staff(identity.RoleAdmin)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	bob, dana := acme.Founder, beta.Founder
	alice := appMember(acme, "alice@example.com", "alice@acme.example")
	carol := appMember(acme, "carol@example.com", "carol@acme.example")
	fay := w.Person("fay@example.com").SignUp()
	acmes := appGroup(ada, acme, "Acme on call", alice.Person)
	betas := appGroup(ada, beta, "Beta on call", dana.Person)
	harbours := appGroup(ada, nil, "Staff", ada.Person, alice.Person)
	harbour.AddApp("Status", pb.AppKind_APP_KIND_OIDC)
	notes := beta.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC)

	// Bob adds the dashboards for Acme, with Acme's own group and people in their lines.
	dashboards, first := acme.Admin().newApp("Dashboards", pb.AppKind_APP_KIND_OIDC,
		ToRole(identity.RoleAdmin, "Admin"), ToGroup(acmes, "Editor"), ToUser(carol.Person.ID, "Viewer"))
	add := appNew(acme, first)
	made := Do(w, acme.Admin().SetTenantApp, add)
	dashboards.registered(made.GetClient(), made.GetClientSecret())
	Equal(t, "whose app it is", made.GetClient().GetTenantId(), acme.ID)

	// Acme asks its members for two steps, and that is what opens Acme's app.
	acme.Admin().SetRule(Members(TwoSteps))
	missing := alice.CannotOpen(dashboards)
	Equal(t, "what Acme's door says", missing.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED)
	Asks(t, missing.GetSteps(), pb.Way_WAY_PASSKEY)
	alicesKey, carolsKey := appPasskey(alice), appPasskey(carol)
	alices, bobs, carols := alice.Open(dashboards, alicesKey), bob.Open(dashboards), carol.Open(dashboards, carolsKey)
	for _, one := range []struct {
		in            *Inside
		role, address string
	}{{alices, "Editor", "alice@acme.example"}, {bobs, "Admin", "bob@acme.example"}, {carols, "Viewer", "carol@acme.example"}} {
		Equal(t, "what "+one.address+" is there", one.in.Role, one.role)
		Equal(t, "the address the app is told", one.in.Address, one.address)
	}

	// A member of Beta is nobody to Acme's app, and reads what somebody of no company at all reads.
	strangers := fay.CannotOpen(dashboards)
	Equal(t, "what the door says to a stranger", strangers.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER)
	Same(t, "what a member of Beta and a stranger are told", dana.CannotOpen(dashboards), strangers)

	// Acme's app names Acme's own people. Whoever else a line names, the refusal does not say who they are.
	var others []*Refusal
	for _, line := range []Allowing{
		ToGroup(betas, "Editor"), ToGroup(harbours, "Editor"), ToUser(dana.Person.ID, "Editor"), ToUser(fay.Person.ID, "Editor"),
		ToUser(identity.NewID(), "Editor"), ToGroup(identity.NewID(), "Editor"),
	} {
		others = append(others, Refused(w, acme.Admin().SetTenantApp, appChange(dashboards, ToNobody, line),
			connect.CodeInvalidArgument, refusal.AppLineInvalid))
	}
	for _, other := range others[1:] {
		if !others[0].Alike(other) {
			t.Errorf("two lines that name nobody of Acme's are told apart: %v and %v", others[0], other)
		}
	}

	// A code goes only to an address that nobody on the way can read.
	for _, address := range []string{"http://dashboards.acme.example/back", "http://10.0.0.7/back", "http://192.168.1.20:8080/back"} {
		Refused(w, acme.Admin().SetTenantApp, appChange(dashboards, func(s *pb.OIDCClientSettings) { s.RedirectUris = []string{address} }),
			connect.CodeInvalidArgument, refusal.AppSettingsInvalid)
	}
	Equal(t, "that Alice is inside after changes that were refused", appIsIn(alices), true)

	// The answer got lost, and Bob's page sends the same request again: it is the app he has, without its secret.
	again := Do(w, acme.Admin().SetTenantApp, add)
	Equal(t, "the app a repeat answers with", again.GetClient().GetClientId(), dashboards.Client.GetClientId())
	Equal(t, "the secret in the answer to a repeat", again.GetClientSecret(), "")
	Equal(t, "Acme's apps after a repeat", appNames(Do(w, acme.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients()), []string{"Dashboards"})

	// So he asks for another secret. The one that got lost opens nothing any more.
	lost, wantsSecret := dashboards.Secret, appChange(dashboards)
	wantsSecret.NewSecret = true
	renewed := Do(w, acme.Admin().SetTenantApp, wantsSecret)
	dashboards.takes(renewed.GetClient(), renewed.GetClientSecret())
	if renewed.GetClientSecret() == "" || dashboards.Secret == lost {
		t.Error("Bob asked for a new secret and has none")
	}
	_, refused := dashboards.asksAboutWith(lost, alices.Session, alice.Network)
	require.NotNil(t, refused, "a question with the lost secret was answered")
	Equal(t, "the reason the lost secret is refused with", refused.Reason, refusal.CredentialRefused)
	// Nobody is put out by it: whoever is inside came in by a login, and not by the app's secret.
	Equal(t, "that Alice is inside after a new secret", appIsIn(alices), true)
	appHeardOf(t, dashboards)

	// For Beta there is no such app, as there is none with an id nobody has.
	forBeta := func(clientID string) *pb.SetTenantAppRequest {
		return &pb.SetTenantAppRequest{
			TenantId: beta.ID, ClientId: clientID, ExpectedRevision: dashboards.Client.GetRevision(),
			Settings: dashboards.asSet(ToNobody, ToEveryone("Viewer")),
		}
	}
	nobodys := "oidc_" + strings.Repeat("a", len(dashboards.Client.GetClientId())-len("oidc_"))
	acmesApp := Refused(w, beta.Admin().SetTenantApp, forBeta(dashboards.Client.GetClientId()), connect.CodeNotFound, refusal.AppUnknown)
	if none := Refused(w, beta.Admin().SetTenantApp, forBeta(nobodys), connect.CodeNotFound, refusal.AppUnknown); !acmesApp.Alike(none) {
		t.Errorf("Beta is told that another company has an app: %v and %v", acmesApp, none)
	}
	Refused(w, beta.Admin().RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: beta.ID, ClientId: dashboards.Client.GetClientId()},
		connect.CodeNotFound, refusal.AppUnknown)

	// It takes the duty security, a person, and a sign-in of just now.
	wants := appChange(dashboards, ToNobody, ToEveryone("Admin"))
	doorsGivesRole(acme.Admin(), carol.Person, identity.RoleAdmin, identity.DutyPeople, identity.DutyDomains)
	Refused(w, doorsAt(carol, acme).SetTenantApp, wants, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, doorsAt(carol, acme).ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	Refused(w, doorsAt(alice, acme).SetTenantApp, wants, connect.CodePermissionDenied, refusal.CallerTenantRole)
	Refused(w, doorsAt(alice, acme).ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}, connect.CodePermissionDenied, refusal.CallerTenantRole)
	pipeline := acme.Admin().AddNonHuman("Deploys")
	pipeline.SignIn()
	Refused(w, pipeline.SetTenantApp, wants, connect.CodePermissionDenied, refusal.CallerIsNonHuman)

	// Two saves of the same revision at once: one is kept, and the other has to read the app again.
	admin := acme.Admin()
	both := []*pb.SetTenantAppRequest{appChange(dashboards, appCalled("Dashboards one")), appChange(dashboards, appCalled("Dashboards two"))}
	appOnlyOne(t, "two saves at once", AtOnce(w, len(both), func(i int) *Refusal {
		_, refused := Try(w, admin.SetTenantApp, both[i])
		return refused
	}), connect.CodeAborted, refusal.AppRevisionStale)
	dashboards.takes(appOfCompany(t, dashboards), "")
	ended := []*Inside{alices, bobs, carols}
	appHeardOf(t, dashboards, ended...)
	alices = alice.Open(dashboards)

	// Acme adds apps until one more fits. Of two that ask for the last place at once one has it, and then there is none.
	most := settings.DefaultWays().TenantApps
	admin = acme.Admin()
	wiki := admin.AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)
	for i := range most - 3 {
		admin.AddApp(fmt.Sprintf("App %d", i+1), pb.AppKind_APP_KIND_OIDC)
	}
	_, plans := admin.newApp("Plans", pb.AppKind_APP_KIND_OIDC)
	_, rota := admin.newApp("Rota", pb.AppKind_APP_KIND_OIDC)
	last := []*pb.SetTenantAppRequest{appNew(acme, plans), appNew(acme, rota)}
	appOnlyOne(t, "two apps at once for the last place", AtOnce(w, len(last), func(i int) *Refusal {
		_, refused := Try(w, admin.SetTenantApp, last[i])
		return refused
	}), connect.CodeFailedPrecondition, refusal.AppsTooMany)
	Equal(t, "how many apps Acme has", len(Do(w, admin.ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients()), most)
	_, forms := admin.newApp("Forms", pb.AppKind_APP_KIND_OIDC)
	Refused(w, admin.SetTenantApp, appNew(acme, forms), connect.CodeFailedPrecondition, refusal.AppsTooMany)

	// The product's owner lets a company have one more. Then they turn the apps of companies off: nobody adds another,
	// and those that are there go on.
	harbour.SetSetting("ways.tenant_apps", most+1)
	Do(w, acme.Admin().SetTenantApp, appNew(acme, forms))
	harbour.SetSetting("ways.tenant_apps", 0)
	_, late := acme.Admin().newApp("Late", pb.AppKind_APP_KIND_OIDC)
	Refused(w, acme.Admin().SetTenantApp, appNew(acme, late), connect.CodeFailedPrecondition, refusal.AppsNotTaken)
	Equal(t, "that Alice is inside once apps are turned off", appIsIn(alices), true)
	Equal(t, "what Alice is in another app of Acme's", alice.Open(wiki).Role, "")

	// Acme's list has Acme's apps and nobody else's.
	names := appNames(Do(w, acme.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients())
	Equal(t, "how many apps are on Acme's list", len(names), most+1)
	for _, foreign := range []string{"Status", "Notes"} {
		if slices.Contains(names, foreign) {
			t.Errorf("Acme's list has %s, which is not Acme's", foreign)
		}
	}
	Equal(t, "Beta's apps", appNames(Do(w, beta.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: beta.ID}).GetClients()), []string{"Notes"})

	// Bob removes the dashboards. Whoever was inside is out, the app is told, and its secret is worth nothing.
	removes := &pb.RemoveTenantAppRequest{TenantId: acme.ID, ClientId: dashboards.Client.GetClientId()}
	removed := Do(w, acme.Admin().RemoveTenantApp, removes)
	appHeardOf(t, dashboards, append(ended, alices)...)
	Equal(t, "a page of a removed app", appStatus(alices), http.StatusFound)
	_, refused = dashboards.asksAbout(alices.Session, alice.Network)
	require.NotNil(t, refused, "a removed app was answered")
	Equal(t, "the reason a removed app is refused with", refused.Reason, refusal.CredentialRefused)
	Same(t, "the answers to removing an app twice", Do(w, acme.Admin().RemoveTenantApp, removes), removed)

	// The product's own staff remove one too, and say why: Acme's owner reads it in a letter and on Acme's list.
	const why = "Reported for sending mail nobody asked for"
	ada.Recently()
	Refused(w, ada.RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: acme.ID, ClientId: wiki.Client.GetClientId()},
		connect.CodeInvalidArgument, refusal.CallReasonInvalid)
	Do(w, ada.RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: acme.ID, ClientId: wiki.Client.GetClientId(), Reason: why})
	told := slices.ContainsFunc(w.Post.To("bob@acme.example"), func(l Letter) bool {
		return l.Kind == "staff_acted" && strings.Contains(l.Text, why)
	})
	Equal(t, "that Acme's owner has a letter that says why", told, true)
	line := acme.Admin().Audited("staff_change", nil, nil)
	Equal(t, "who removed the app, on Acme's list", line.GetActorAddress(), staffActor)
	Equal(t, "why, on Acme's list", line.GetGivenReason(), why)

	// An hour later Bob's own sign-in is too old for a change, and he reads the list all the same.
	w.Pass(time.Hour)
	visit := bob.Enter(acme)
	listed := Do(w, visit.ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients()
	at := slices.IndexFunc(listed, func(one *pb.OIDCClient) bool { return one.GetSettings().GetName() == "Forms" })
	require.GreaterOrEqual(t, at, 0, "Forms is not on Acme's list")
	changes := &pb.SetTenantAppRequest{
		TenantId: acme.ID, ClientId: listed[at].GetClientId(), ExpectedRevision: listed[at].GetRevision(), Settings: listed[at].GetSettings(),
	}
	old := Refused(w, visit.SetTenantApp, changes, connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	if len(old.Steps()) == 0 {
		t.Error("Bob is not told what to prove again")
	}
	Refused(w, visit.RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: acme.ID, ClientId: listed[at].GetClientId()},
		connect.CodeFailedPrecondition, refusal.MoreProofNeeded)
	harbour.SetSetting("ways.tenant_apps", most+1)
	boards := acme.Admin().AddApp("Boards", pb.AppKind_APP_KIND_OIDC)
	alice.Recently()
	dana.Recently()
	alices, danas := alice.Open(boards), dana.Open(notes)

	// Acme is suspended, and its apps close with it. To its own people it is no company of theirs, and Beta goes on.
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{ProjectId: harbour.ID, TenantId: acme.ID, Reason: "An invoice is open"})
	Equal(t, "that Alice is inside the app of a suspended company", appIsIn(alices), false)
	appHeardOf(t, boards, alices)
	Equal(t, "what the door of a suspended company says", alice.CannotOpen(boards).GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER)
	Equal(t, "that Dana is inside Beta's app", appIsIn(danas), true)
}

// TestAMemberOpensACompanysApp follows a link to a company's app, meets that company's door, and is known to the app
// by what the company knows.
func TestAMemberOpensACompanysApp(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	ada := harbour.Staff(identity.RoleAdmin)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()
	google := w.Provider("google").Account("alice@example.com")
	laptop.Add(google)
	Do(w, laptop.UpdateProfile, &pb.UpdateProfileRequest{Name: "Alice Adams"})
	doorsJoins(acme.Admin(), laptop, "alice@acme.example")
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	onCall := appGroup(ada, acme, "On call", alice)
	dashboards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, ToRole(identity.RoleAdmin, "Admin"), ToGroup(onCall, "Editor"))
	plans := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	wiki := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Writer"), Untold, appInTwoSteps)
	survey := harbour.AddApp("Survey", pb.AppKind_APP_KIND_OIDC, func(s *pb.OIDCClientSettings) { s.RequireConsent = true })

	// Acme takes a code to an address of its own, or a passkey, and asks again after twelve hours. Alice's phone is
	// signed in by Google with an address of hers that is not Acme's.
	acme.Admin().SetRule(Members(Ways(pb.Way_WAY_EMAIL_CODE, pb.Way_WAY_PASSKEY), doorsOwnAddresses, AskedAgainAfter(12*time.Hour)))
	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	phone.SignIn(google)

	// The page says whose app it is, what she would be there, and the one thing Acme's door still asks for.
	asked, err := phone.asksFor(dashboards, "/")
	require.NoError(t, err)
	shown, refused := asked.read()
	require.Nil(t, refused)
	Equal(t, "the name of the app", shown.GetClientName(), "Dashboards")
	Equal(t, "whose app it is", shown.GetTenantId(), acme.ID)
	Equal(t, "whose look the page has", shown.GetLook().GetTenant().GetName(), "Acme")
	Equal(t, "that a line fits her", shown.GetFits(), true)
	Equal(t, "what she would be there", shown.GetAppRole(), "Editor")
	Equal(t, "that she may open it before she proved more", shown.GetMayOpen(), false)
	Equal(t, "what Acme's door says", shown.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED)
	Equal(t, "what Acme's door asks for", shown.GetSteps(), []*pb.ProofStep{{AnyOf: []*pb.WayOption{
		{Way: pb.Way_WAY_EMAIL_CODE, IdentifierId: phone.Has("alice@acme.example").GetId(), Shown: "a•••@acme.example"},
		{Way: pb.Way_WAY_PASSKEY, Add: true},
	}}})

	// She proves it, and is sent back with a code. Whoever else has the code gets nothing for it, and does not use it
	// up: not another app, not somebody without the verifier, and not at another return address.
	ready := asked.ready(alice.Code("alice@acme.example"))
	Equal(t, "that an app of Acme's own asks her to agree to anything", ready.GetConsentRequired(), false)
	to, refused := asked.decides(ready.GetRevision(), true)
	require.Nil(t, refused)
	grant, err := asked.trade(to)
	require.NoError(t, err)
	trades := func(by *App, field, value string) string {
		sent := maps.Clone(grant)
		if field != "" {
			sent.Set(field, value)
		}
		got, err := by.trades(t.Context(), sent)
		require.NoError(t, err)
		return got.Error
	}
	Equal(t, "a trade by another app", trades(plans, "", ""), "invalid_grant")
	Equal(t, "a trade with a wrong verifier", trades(dashboards, "code_verifier", randomHex(32)), "invalid_grant")
	Equal(t, "a trade at another return address", trades(dashboards, "redirect_uri", dashboards.Server.URL+"/other"), "invalid_grant")
	in, err := asked.lands(to)
	require.NoError(t, err)

	// The app learns who she is at Acme and what she is there. It learns nothing of Beta, nor of her own address.
	Equal(t, "whom the app let in", in.User, alice.ID)
	Equal(t, "the name it knows her by", in.shown.Name, "Alice Adams")
	Equal(t, "the address it knows her by", in.Address, "alice@acme.example")
	Equal(t, "what she is there", in.Role, "Editor")
	status, profile, err := dashboards.profile(t.Context(), in.access)
	require.NoError(t, err)
	Equal(t, "the status of her profile", status, http.StatusOK)
	for _, foreign := range []string{"alice@example.com", beta.ID, "Beta"} {
		if strings.Contains(fmt.Sprint(in.said)+profile, foreign) {
			t.Errorf("the app was told %s, which is none of Acme's", foreign)
		}
	}
	standing, refused := dashboards.asksAbout(in.Session, phone.Network)
	require.Nil(t, refused)
	Equal(t, "whom the session is of", standing.GetUserId(), alice.ID)
	Equal(t, "the role the session has", standing.GetAppRole(), "Editor")

	// Acme's list says that she opened an app. The product's says which one and as what.
	opened := acme.Admin().Audited("app_opened", alice, nil)
	Equal(t, "who opened an app, on Acme's list", opened.GetActorUserId(), alice.ID)
	Equal(t, "by which address, on Acme's list", opened.GetActorAddress(), "alice@acme.example")
	ada.Renew()
	lines := Do(w, ada.ListAuditEvents, &pb.ListAuditEventsRequest{EventType: "app_opened", ActorUserId: alice.ID}).GetEvents()
	require.Len(t, lines, 1)
	Equal(t, "which app, on the product's list", lines[0].GetTargetUserId(), dashboards.Client.GetClientId())
	for _, word := range []string{in.Session, "Dashboards", "Editor"} {
		if !strings.Contains(lines[0].GetDetails(), word) {
			t.Errorf("the product's list does not say %s: %s", word, lines[0].GetDetails())
		}
	}

	// The next app of Acme's opens without a question, as its door has what it asks for.
	Equal(t, "what she is in the next app", phone.Open(plans).Role, "Reader")

	// The code comes a second time. Somebody else has it too, so what the first one gave is over.
	Equal(t, "a code used twice", trades(dashboards, "", ""), "invalid_grant")
	Equal(t, "that she is inside after her code was used twice", appIsIn(in), false)
	appHeardOf(t, dashboards, in)

	// Opened again from the same session, the app has one session of hers, and it is the new one.
	first := phone.Open(dashboards)
	second := phone.Open(dashboards)
	Equal(t, "that the session before the last goes on", appIsIn(first), false)
	Equal(t, "that the last session goes on", appIsIn(second), true)
	appHeardOf(t, dashboards, in, first)

	// A code waits a minute, and then it is worth nothing.
	asked, err = phone.asksFor(dashboards, "/")
	require.NoError(t, err)
	to, refused = asked.decides(asked.ready().GetRevision(), true)
	require.Nil(t, refused)
	grant, err = asked.trade(to)
	require.NoError(t, err)
	w.Pass(2 * time.Minute)
	Equal(t, "a code of two minutes ago", trades(dashboards, "", ""), "invalid_grant")

	// A browser alters what the app asked for. Without the proof that PKCE needs, the request ends on a page
	// of the product's, as nobody is sent to a company's app before they are known. With another state or another nonce
	// the app itself does not believe the answer.
	page := appFollows(t, phone, dashboards, func(query url.Values) { query.Del("code_challenge") })
	Equal(t, "where a request without PKCE ends", page.at.Hostname(), w.Product.Host)
	Equal(t, "the page of a request without PKCE", page.status, http.StatusBadRequest)
	for _, field := range []string{"state", "nonce"} {
		page = appFollows(t, phone, dashboards, func(query url.Values) { query.Set(field, randomHex(16)) })
		require.NotEmpty(t, page.request, page.says())
		altered := &appAsk{d: phone, a: dashboards, b: phone.browser(), request: page.request, at: page.at}
		to, refused = altered.decides(altered.ready().GetRevision(), true)
		require.Nil(t, refused)
		back, err := altered.follows(to)
		require.NoError(t, err)
		Equal(t, "the page of an answer with another "+field, back.status, http.StatusForbidden)
	}

	// An app of the product's asks her to agree to what it reads. She says no: it hears that, and nothing of her.
	agrees := func() (*appAsk, *pb.GetOIDCAuthorizationResponse) {
		t.Helper()
		asked, err := phone.asksFor(survey, "/")
		require.NoError(t, err)
		return asked, asked.ready()
	}
	asked, ready = agrees()
	Equal(t, "that the first opening asks her to agree", ready.GetConsentRequired(), true)
	Equal(t, "what she is asked to agree to",
		slices.Sorted(slices.Values(ready.GetScopes())), slices.Sorted(slices.Values(survey.Client.GetSettings().GetScopes())))
	to, refused = asked.decides(ready.GetRevision(), false)
	require.Nil(t, refused)
	back, err := url.Parse(to)
	require.NoError(t, err)
	Equal(t, "what the app is told when she says no", back.Query().Get("error"), "access_denied")
	Equal(t, "a code in that answer", back.Query().Has("code"), false)
	page, err = asked.follows(to)
	require.NoError(t, err)
	Equal(t, "the app's page when she said no", page.status, http.StatusForbidden)
	Equal(t, "how many are inside after she said no", appOfProduct(t, survey).GetStatus().GetOpenSessions(), int32(0))

	// She says yes, once. After the app changed what it reads it asks again.
	asked, ready = agrees()
	Equal(t, "that it asks again after she said no", ready.GetConsentRequired(), true)
	Equal(t, "whom the app of the product's let in", asked.opens().User, alice.ID)
	_, ready = agrees()
	Equal(t, "that it asks again after she said yes", ready.GetConsentRequired(), false)
	survey.changed(harbour.signedInOwner().Client, func(s *pb.OIDCClientSettings) { s.Scopes = []string{apps.ScopeOpenID, apps.ScopeEmail} })
	asked, ready = agrees()
	Equal(t, "that it asks again after it changed", ready.GetConsentRequired(), true)
	Equal(t, "the address an app of the product's knows her by", asked.opens().Address, "alice@example.com")

	// The wiki wants two steps, so she has a passkey asked for. It renews while the door would still open.
	Asks(t, phone.CannotOpen(wiki).GetSteps(), pb.Way_WAY_PASSKEY)
	passkey := appPasskey(phone)
	writes := phone.Open(wiki, passkey)
	Equal(t, "what she is in the wiki", writes.Role, "Writer")
	Equal(t, "a renewal at once", writes.Renewed(), "")
	w.Pass(30 * time.Minute)
	Equal(t, "a renewal within the hour", writes.Renewed(), "")
	Equal(t, "a page after a renewal", appStatus(writes), http.StatusOK)

	// Acme's rule grows stricter, and there is no renewal any more until she has proved what it asks for now.
	acme.Admin().SetRule(Members(AskedAgainAfter(10 * time.Minute)))
	Equal(t, "a renewal after the rule grew stricter", writes.Renewed(), "invalid_grant")
	Equal(t, "a page after the rule grew stricter", appStatus(writes), http.StatusFound)
	Equal(t, "a renewal once she proved what the new rule asks for", phone.Open(wiki, passkey).Renewed(), "")

	// Two tabs open one app at the same moment, and leave one session of it.
	tabs := make([]*appAsk, 2)
	revisions := make([]int64, len(tabs))
	for i := range tabs {
		tabs[i], err = phone.asksFor(plans, "/")
		require.NoError(t, err)
		revisions[i] = tabs[i].ready().GetRevision()
	}
	type tab struct {
		in  *Inside
		err error
	}
	left := 0
	for _, one := range AtOnce(w, len(tabs), func(i int) tab {
		to, refused := tabs[i].decides(revisions[i], true)
		if refused != nil {
			return tab{err: fmt.Errorf("%v, %s (%s)", refused.Code, refused.Says, refused.Reason)}
		}
		in, err := tabs[i].lands(to)
		return tab{in, err}
	}) {
		switch {
		case one.err != nil:
			t.Logf("one of two tabs did not come in: %v", one.err)
		case appIsIn(one.in):
			left++
		}
	}
	Equal(t, "how many of two tabs stay inside", left, 1)
	Equal(t, "how many sessions two tabs leave", appOfCompany(t, plans).GetStatus().GetOpenSessions(), int32(1))
}

// TestAStrangerFollowsALinkToAnApp shows somebody without access neither the app nor whose it is.
func TestAStrangerFollowsALinkToAnApp(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	ada := harbour.Staff(identity.RoleAdmin)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := appMember(acme, "alice@example.com", "alice@acme.example")
	carol := appMember(acme, "carol@example.com", "carol@acme.example")
	gina := appMember(acme, "gina@example.com", "gina@acme.example")
	omar := appMember(acme, "omar@example.com", "omar@acme.example")
	Do(w, acme.Admin().SetTenantLook, &pb.SetTenantLookRequest{TenantId: acme.ID, Look: &pb.TenantLook{Help: "Ask Bob, extension 12"}})
	onCall := appGroup(ada, acme, "On call", alice.Person, gina.Person, omar.Person)
	dashboards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_OIDC, ToGroup(onCall, "Editor"))
	foreign := []string{"Acme", "acme.example", "Dashboards", acme.ID, "Ask Bob"}
	sayNothing := func(what, text string) {
		t.Helper()
		for _, word := range foreign {
			if strings.Contains(text, word) {
				t.Errorf("%s says %q", what, word)
			}
		}
	}

	// Nobody is signed in: the browser is on the product's own page to sign in, without a word of whose app it was.
	fay := w.Person("fay@example.com").Device("Laptop")
	asked, err := fay.asksFor(dashboards, "/")
	require.NoError(t, err)
	Equal(t, "whose page asks her to sign in", asked.at.Host, harbour.Host)
	opens, err := asked.b.asks(asked.at.String(), nil, nil)
	require.NoError(t, err)
	page, err := asked.b.sends(asked.b.client, opens)
	require.NoError(t, err)
	Equal(t, "the status of that page", page.status, http.StatusOK)
	sayNothing("the page to sign in", page.text)
	_, refused := asked.read()
	require.NotNil(t, refused, "a request was shown to nobody in particular")
	Equal(t, "the refusal to somebody who is not signed in", refused.Code, connect.CodeUnauthenticated)
	sayNothing("the refusal to somebody who is not signed in", refused.Says)

	// Fay signs in, and has no place at Acme. The page is told that she has no access, and nothing besides.
	fay.SignUp(fay.Person.Code("fay@example.com"))
	shown := asked.staysOut()
	Equal(t, "what the door says to a stranger", shown.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER)
	Equal(t, "what a stranger is told", shown, &pb.GetOIDCAuthorizationResponse{
		RequestId: asked.request, Revision: 1, ClientId: dashboards.Client.GetClientId(), RequestExpiresAtMs: shown.GetRequestExpiresAtMs(),
		Door: pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER, Look: shown.GetLook(),
	})
	sayNothing("what a stranger is told", inWords(shown))
	for range 2 {
		again, refused := asked.read()
		require.Nil(t, refused)
		Equal(t, "what she is told when she reads it again", again, shown)
	}

	// By hand it is the same, whether she says yes or no. The app hears of nothing.
	Refused(w, fay.DecideOIDCAuthorization, asked.decision(0, false), connect.CodePermissionDenied, refusal.AppNotOpened)
	Equal(t, "browsers that came back to the app", dashboards.cameBack(), 0)
	Equal(t, "codes the app asked about", dashboards.callsTo(apps.TokenPath), 0)
	appHeardOf(t, dashboards)

	// The product's list has a line that she was refused, one for three looks at the page. Acme's list has none, so
	// nobody at Acme can send her a link and read that she came.
	refusedOnes := func(who *Person) []*pb.AuditEvent {
		t.Helper()
		ada.Renew()
		return Do(w, ada.ListAuditEvents, &pb.ListAuditEventsRequest{EventType: "app_refused", ActorUserId: who.ID}).GetEvents()
	}
	lines := refusedOnes(fay.Person)
	require.Len(t, lines, 1)
	Equal(t, "which app refused her", lines[0].GetTargetUserId(), dashboards.Client.GetClientId())
	Equal(t, "that the line says she was let in", lines[0].GetSuccess(), false)
	Equal(t, "what Acme reads of a stranger", len(doorsAudit(acme.Admin(), "app_refused")), 0)

	// Links that lead to no app end on a page of the product's, which repeats nothing of them.
	for what, change := range map[string]func(url.Values){
		"an app nobody has": func(query url.Values) { query.Set("client_id", "oidc_zyxwzyxwzyxwzyxwzyxwzyxwzy") },
		"a return address the app does not have": func(query url.Values) {
			query.Set("redirect_uri", "https://zyxw.example/back")
		},
		"an app that is asked about in words": func(query url.Values) {
			query.Set("client_id", "<b>zyxw</b>")
		},
	} {
		page := appFollows(t, fay, dashboards, change)
		Equal(t, "whose page "+what+" ends on", page.at.Host, harbour.Host)
		Equal(t, "the status for "+what, page.status, http.StatusBadRequest)
		Equal(t, "a request to decide about, for "+what, page.request, "")
		sayNothing("the page for "+what, page.text)
		if strings.Contains(page.text, "zyxw") {
			t.Errorf("the page for %s repeats the link", what)
		}
	}
	Equal(t, "browsers that came back to the app after wrong links", dashboards.cameBack(), 0)

	// Carol belongs to Acme, and no line fits her. She is told which app it is, that it is not hers, and whom to ask.
	carols, err := carol.asksFor(dashboards, "/")
	require.NoError(t, err)
	shown = carols.staysOut()
	Equal(t, "the app that no line opens for her", shown.GetClientName(), "Dashboards")
	Equal(t, "that a line fits her", shown.GetFits(), false)
	Equal(t, "what the door says to her", shown.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED)
	Equal(t, "whom she is to ask", shown.GetLook().GetTenant().GetHelp(), "Ask Bob, extension 12")
	Asks(t, shown.GetSteps())
	_, refused = carols.read()
	require.Nil(t, refused)

	// Gina's place has ended, and she hears that. Omar is switched off, and is told no more than a stranger.
	Do(w, acme.Admin().SetMembershipEnd, &pb.SetMembershipEndRequest{
		TenantId: acme.ID, UserId: gina.Person.ID, EndsAt: timestamppb.New(w.Clock.Now()),
	})
	shown = gina.CannotOpen(dashboards)
	Equal(t, "what the door says to somebody whose place ended", shown.GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED)
	Equal(t, "the app that is closed to her", shown.GetClientName(), "Dashboards")
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: omar.Person.ID})
	Same(t, "what a stranger and somebody who was switched off are told", omar.CannotOpen(dashboards), fay.CannotOpen(dashboards))

	// Acme's list has Carol and Gina by the addresses Acme knows, once each, and neither Omar nor Fay.
	var named []string
	for _, line := range doorsAudit(acme.Admin(), "app_refused") {
		Equal(t, "that a refusal is written as a success", line.GetSuccess(), false)
		named = append(named, line.GetActorAddress())
	}
	Equal(t, "who was refused, on Acme's list", slices.Sorted(slices.Values(named)), []string{"carol@acme.example", "gina@acme.example"})
	Equal(t, "lines about Carol on the product's list", len(refusedOnes(carol.Person)), 1)
	Equal(t, "lines about Omar on the product's list", len(refusedOnes(omar.Person)), 1)

	// Alice signs in on the page Fay had open. It is hers now, and she comes into the app.
	members := &appAsk{d: alice, a: dashboards, b: asked.b, request: asked.request, at: asked.at}
	ready := members.ready()
	Equal(t, "the app on the page once a member reads it", ready.GetClientName(), "Dashboards")
	in := members.opens()
	Equal(t, "whom the app let in", in.User, alice.Person.ID)
	Equal(t, "what she is there", in.Role, "Editor")

	// The product's staff suspend Acme. From then on its own members read what a stranger does.
	Do(w, w.Staffed().AdminSuspendTenant, &pb.AdminSuspendTenantRequest{ProjectId: harbour.ID, TenantId: acme.ID, Reason: "An invoice is open"})
	Same(t, "what a stranger and a member of a suspended company are told", alice.CannotOpen(dashboards), fay.CannotOpen(dashboards))
	appHeardOf(t, dashboards, in)
}

// appsOf is the list of apps a device is shown.
func appsOf(d *Device) []*pb.MyApp {
	d.w.T.Helper()
	d.Renew()
	return Do(d.w, d.ListMyApps, &pb.ListMyAppsRequest{}).GetApps()
}

// appLines are the lines of such a list in its order: which app, whose it is, and as what it opens.
func appLines(mine []*pb.MyApp) []string {
	lines := make([]string, len(mine))
	for i, one := range mine {
		lines[i] = fmt.Sprintf("%s of %s as %q", one.GetName(), cmp.Or(one.GetTenantName(), "the product"), one.GetAppRole())
	}
	return lines
}

// appsAgree tries every one of these apps on a device: each that its list has opens in the role the list says, or asks
// for the steps the list says, and none that is missing there opens.
func appsAgree(t *testing.T, d *Device, among ...*App) {
	t.Helper()
	mine := appsOf(d)
	for _, a := range among {
		at := slices.IndexFunc(mine, func(one *pb.MyApp) bool { return one.GetClientId() == a.Client.GetClientId() })
		if at < 0 {
			d.CannotOpen(a)
			continue
		}
		listed := mine[at]
		if listed.GetDoor() == pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED {
			Equal(t, "what "+a.name()+" opens as", d.Open(a).Role, listed.GetAppRole())
			continue
		}
		shown := d.CannotOpen(a)
		Equal(t, "what the door of "+a.name()+" says", shown.GetDoor(), listed.GetDoor())
		Equal(t, "what the door of "+a.name()+" asks for", shown.GetSteps(), listed.GetSteps())
	}
	known := make(map[string]bool, len(among))
	for _, a := range among {
		known[a.Client.GetClientId()] = true
	}
	for _, one := range mine {
		if !known[one.GetClientId()] {
			t.Errorf("the list has %s, which is not to be opened", one.GetName())
		}
	}
}

// TestOneListHasEveryAppALoginOpens gives somebody one page to start from.
func TestOneListHasEveryAppALoginOpens(t *testing.T) {
	t.Parallel()
	t.Run("a child", appsOfAChild)
	w := appWorld(t)
	harbour := w.Product
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	alice := w.Person("alice@example.com", "alice@acme.example")
	laptop := alice.SignUp()
	doorsJoins(beta.Admin(), laptop, "alice@example.com")
	doorsJoins(acme.Admin(), laptop, "alice@acme.example")
	gus := w.Person("gus@example.com").SignUp()
	doorsJoins(acme.Admin(), gus, "gus@example.com", doorsAsGuest)

	// The apps are added in another order than a list has them. Each has a line, and not every line is for Alice.
	ledger := beta.Admin().AddApp("Ledger", pb.AppKind_APP_KIND_OIDC, ToUser(beta.Founder.Person.ID, "Keeper"))
	notes := beta.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC, ToEveryone("Writer"))
	plans := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)
	boards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_GATE,
		ToRole(identity.RoleAdmin, "Admin"), ToRole(identity.RoleMember, "Viewer"))
	status := harbour.AddApp("Status", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	billing := harbour.AddApp("Billing", pb.AppKind_APP_KIND_OIDC, ToRole(identity.RoleAdmin, "Keeper"))
	every := []*App{ledger, notes, plans, boards, status, billing}
	beta.Admin().SetRule(Members(TwoSteps))

	// The product's own come first, then those of each company by its name, each with her role and where it starts.
	mine := appsOf(laptop)
	Equal(t, "Alice's apps", appLines(mine), []string{
		`Status of the product as "Reader"`, `Dashboards of Acme as "Viewer"`, `Plans of Acme as ""`, `Notes of Beta as "Writer"`,
	})
	Equal(t, "an app of the product's", mine[0], &pb.MyApp{
		ClientId: status.Client.GetClientId(), Name: "Status", LaunchUrl: status.Server.URL + "/", AppRole: "Reader",
	})
	Equal(t, "an app of Acme's", mine[1], &pb.MyApp{
		ClientId: boards.Client.GetClientId(), Name: "Dashboards", LaunchUrl: boards.Server.URL + "/",
		TenantId: acme.ID, TenantName: "Acme", AppRole: "Viewer",
	})

	// Beta asks for two steps, so its app is there with the step that is missing. No word is there of the two that no
	// line opens for her.
	Equal(t, "what Beta's door says", mine[3].GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED)
	Asks(t, mine[3].GetSteps(), pb.Way_WAY_PASSKEY)
	for _, word := range []string{"Ledger", "Billing"} {
		if strings.Contains(inWords(mine), word) {
			t.Errorf("her list speaks of %s, which no line opens for her", word)
		}
	}
	appsAgree(t, laptop, every...)

	// Her phone is signed in with nothing but Acme's address, and has Acme's apps alone.
	w.Pass(time.Minute)
	phone := alice.Device("Phone")
	phone.SignIn(alice.Code("alice@acme.example"))
	Equal(t, "the apps of a session that opens Acme alone", appLines(appsOf(phone)),
		[]string{`Dashboards of Acme as "Viewer"`, `Plans of Acme as ""`})
	appsAgree(t, phone, every...)

	// Once she proved the second step, nothing is missing for Beta's.
	laptop.Prove(appPasskey(laptop))
	mine = appsOf(laptop)
	require.Len(t, mine, 4)
	Equal(t, "what Beta's door says after the second step", mine[3].GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED)
	Asks(t, mine[3].GetSteps())
	appsAgree(t, laptop, every...)

	// A guest of Acme's has what Acme opens to everyone, and not what it opens to its members.
	Equal(t, "the apps of a guest", appLines(appsOf(gus)), []string{`Status of the product as "Reader"`, `Plans of Acme as ""`})
	appsAgree(t, gus, every...)

	// Alice becomes an admin of Acme, and the next list says what she is now.
	doorsGivesRole(acme.Admin(), alice, identity.RoleAdmin)
	Equal(t, "Alice's apps once she is an admin of Acme", appLines(appsOf(laptop)), []string{
		`Status of the product as "Reader"`, `Dashboards of Acme as "Admin"`, `Plans of Acme as ""`, `Notes of Beta as "Writer"`,
	})
	appsAgree(t, laptop, every...)

	// One app is switched off and one is removed. Both are gone from the list, and their links lead to no question.
	plans.changed(acme.Admin().Client, func(s *pb.OIDCClientSettings) { s.Disabled = true })
	Do(w, acme.Admin().RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: acme.ID, ClientId: boards.Client.GetClientId()})
	Equal(t, "Alice's apps without one that is off and one that is removed", appLines(appsOf(laptop)),
		[]string{`Status of the product as "Reader"`, `Notes of Beta as "Writer"`})
	for _, gone := range []*App{plans, boards} {
		if asked, err := laptop.asksFor(gone, "/"); err == nil {
			t.Errorf("%s is gone, and the product asks whether to open it at %s", gone.name(), asked.at.Path)
		}
	}
	left := []*App{ledger, notes, status, billing}
	appsAgree(t, laptop, left...)

	// Her place at Beta ends, and Beta's app goes with it. It is back as soon as the place is. One network opens so many
	// apps a minute, and no more.
	w.Pass(time.Minute)
	guestEnds(beta.Admin(), alice, timestamppb.New(w.Clock.Now()))
	Equal(t, "Alice's apps while her place at Beta is paused", appLines(appsOf(laptop)), []string{`Status of the product as "Reader"`})
	Equal(t, "what the door of a paused place says", laptop.CannotOpen(notes).GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED)
	appsAgree(t, laptop, left...)
	guestEnds(beta.Admin(), alice, nil)
	Do(w, beta.Admin().RestoreTenantMember, &pb.RestoreTenantMemberRequest{TenantId: beta.ID, UserId: alice.ID})
	Equal(t, "Alice's apps once her place at Beta is back", appLines(appsOf(laptop)),
		[]string{`Status of the product as "Reader"`, `Notes of Beta as "Writer"`})
	appsAgree(t, laptop, left...)
}

// appsOfAChild shows a child no app, although a line for everyone is there: apps are for people who answer for
// themselves. The parent has them.
func appsOfAChild(t *testing.T) {
	t.Parallel()
	w := appWorld(t,
		Host(func(c *identityserver.Config) { c.AgeGateEnabled = true }),
		Set("ways.default_rule", map[string]any{
			"members":  map[string]any{"ways": []string{identity.WayPasskey}},
			"children": map[string]any{"ways": []string{identity.WayPassword, identity.WayPasskey}},
		}))
	pat := productParent(w, "pat@example.com")
	robin := pat.child("robin")
	status := w.Product.AddApp("Status", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	photos := pat.Admin().AddApp("Photos", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))

	Equal(t, "the apps of a parent", appLines(appsOf(pat.Founder)),
		[]string{`Status of the product as "Reader"`, `Photos of The Larches as "Viewer"`})
	Equal(t, "the apps of a child", len(appsOf(robin)), 0)
	for _, a := range []*App{status, photos} {
		asked, err := robin.asksFor(a, "/")
		require.NoError(t, err)
		_, refused := asked.read()
		require.NotNil(t, refused, "%s is shown to a child", a.name())
		Equal(t, "the reason a child is refused "+a.name()+" with", refused.Reason, refusal.AppPersonOnly)
	}
}

// TestAnAppClosesWithThePlace ends somebody's place, and closes that company's apps in the same step.
func TestAnAppClosesWithThePlace(t *testing.T) {
	t.Parallel()
	w := appWorld(t, Servers(2))
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	alice := w.Person("alice@example.com", "alice@acme.example", "alice@beta.example")
	laptop := alice.SignUp()
	doorsJoins(acme.Admin(), laptop, "alice@acme.example")
	doorsJoins(beta.Admin(), laptop, "alice@beta.example")
	wiki := beta.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC, ToEveryone("Writer"))
	boards := beta.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_GATE, ToEveryone("Viewer"))
	notes := beta.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC, ToEveryone("Writer"), Untold)
	forms := beta.Admin().AddApp("Forms", pb.AppKind_APP_KIND_OIDC, ToEveryone(""))
	plans := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	news := w.Product.AddApp("News", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))

	// Three apps of Beta's are open to Alice, one of them behind a gate, and so are one of Acme's and one of the
	// product's. A fourth of Beta's was handed a code for her, and has not asked for anything with it yet.
	inWiki, inBoards, inNotes := laptop.Open(wiki), laptop.Open(boards), laptop.Open(notes)
	inPlans, inNews := laptop.Open(plans), laptop.Open(news)
	asked, err := laptop.asksFor(forms, "/")
	require.NoError(t, err)
	to, refused := asked.decides(asked.ready().GetRevision(), true)
	require.Nil(t, refused)
	grant, err := asked.trade(to)
	require.NoError(t, err)

	// Dana ends her place, now. In that moment her sessions at Beta's apps are over, before any app was told.
	wiki.Server.Is(Failing)
	guestEnds(beta.Admin(), alice, timestamppb.New(w.Clock.Now()))
	for _, in := range []*Inside{inWiki, inBoards, inNotes} {
		Equal(t, "that she is inside "+in.App.name()+" once her place is over", appIsIn(in), false)
	}
	Equal(t, "words the wiki was sent by then", len(wiki.Server.Asked(appSignedOut)), 0)

	// Nothing that an app has of her gets it anything more: neither its renewal, nor its question for her profile, nor
	// the code it kept.
	Equal(t, "a renewal once her place is over", inNotes.Renewed(), "invalid_grant")
	status, _, err := notes.profile(t.Context(), inNotes.access)
	require.NoError(t, err)
	Equal(t, "the status of her profile once her place is over", status, http.StatusUnauthorized)
	got, err := forms.trades(t.Context(), grant)
	require.NoError(t, err)
	Equal(t, "a code of hers once her place is over", got.Error, "invalid_grant")

	// The wiki is told at once, and answers with an error twice. It is told again after five seconds, and after ten.
	words := func(after Span, sent int) {
		t.Helper()
		w.Pass(after)
		Equal(t, "words the wiki was sent after "+after.String()+" more", len(wiki.Server.Asked(appSignedOut)), sent)
	}
	words(0, 1)
	words(4*time.Second, 1)
	words(time.Second, 2)
	wiki.Server.Is(Well)
	words(9*time.Second, 2)
	words(time.Second, 3)
	words(time.Minute, 3)

	// Each of the three words names the same session, is signed, and has nobody's address in it. The wiki has put her
	// out, and does not take one of them a second time.
	appHeardOf(t, wiki, inWiki)
	Equal(t, "a page of the wiki once it was told", appStatus(inWiki), http.StatusFound)
	sent := wiki.Server.Asked(appSignedOut)
	for _, word := range sent {
		require.NoError(t, word.ParseForm())
		parts := strings.Split(word.PostForm.Get("logout_token"), ".")
		require.Len(t, parts, 3)
		says, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		if strings.Contains(string(says), "@") {
			t.Errorf("a word to the wiki names somebody by an address: %s", says)
		}
	}
	Equal(t, "the answer to a word that came before", appResends(t, sent[len(sent)-1], wiki), http.StatusForbidden)

	// The gate asks, and lets her through no more. The dashboards see none of it.
	reached := boards.gate.Load().reached.Load()
	Equal(t, "a page of the dashboards a minute after her place ended", appStatus(inBoards), http.StatusFound)
	Equal(t, "requests that reached the dashboards", boards.gate.Load().reached.Load(), reached)

	// What is not Beta's stays open.
	for _, in := range []*Inside{inPlans, inNews} {
		Equal(t, "that she is inside "+in.App.name()+" as before", appIsIn(in), true)
		Equal(t, "a page of "+in.App.name(), appStatus(in), http.StatusOK)
		appHeardOf(t, in.App)
	}
	for _, a := range []*App{wiki, boards, notes, forms} {
		Equal(t, "what the door of "+a.name()+" says", laptop.CannotOpen(a).GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED)
	}

	appCauses(t, beta)
	appOpensAsItEnds(t, beta, notes)

	// Acme's app has gone for good. Alice's place at Acme ends, and the service tries for a day to say so. Then it gives
	// up, which Acme reads on its list, and does not begin again when the app is back.
	plans.Server.Is(Gone)
	guestEnds(acme.Admin(), alice, timestamppb.New(w.Clock.Now()))
	w.Settle()
	since := w.Clock.Now()
	Equal(t, "since when Acme's app takes no word", appOfCompany(t, plans).GetStatus().GetTellingFailsSinceMs(), since.UnixMilli())
	w.Pass(23 * time.Hour)
	Equal(t, "words the service gave up on within a day", w.Log.Count("app never told", "", ""), 0)
	w.Pass(2 * time.Hour)
	Equal(t, "words the service gave up on after a day", w.Log.Count("app never told", "client_id", plans.Client.GetClientId()), 1)
	Equal(t, "how Acme's app hears of an end after a day", appOfCompany(t, plans).GetStatus(),
		&pb.AppStatus{TellingFailsSinceMs: since.UnixMilli()})
	plans.Server.Is(Well)
	w.Pass(Day)
	appHeardOf(t, plans)
}

// appCauses puts people out of an app of Beta's by everything else that ends an opening. Each time the app is told of
// the one it concerns, and Dana stays inside, until something concerns everybody.
func appCauses(t *testing.T, beta *Company) {
	t.Helper()
	w, dana := beta.w, beta.Founder
	ada := w.Product.Staff(identity.RoleAdmin)
	editors := appGroup(ada, beta, "Editors")
	guide := beta.Admin().AddApp("Guide", pb.AppKind_APP_KIND_OIDC,
		ToUser(dana.Person.ID, "Owner"), ToRole(identity.RoleAdmin, "Admin"), ToGroup(editors, "Editor"), ToEveryone("Reader"))
	danas := dana.Open(guide)
	Equal(t, "what Dana is in the guide", danas.Role, "Owner")

	var ended []*Inside
	for _, cause := range []struct {
		name, does string
		change     func(d *Device)
	}{
		{"anna", "got a role that another line fits", func(d *Device) {
			doorsGivesRole(beta.Admin(), d.Person, identity.RoleAdmin)
		}},
		{"ben", "left a group", func(d *Device) {
			appGroupMoves(beta, editors, nil, []*Person{d.Person})
		}},
		{"chloe", "was removed", func(d *Device) {
			Do(w, beta.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: beta.ID, UserId: d.Person.ID})
		}},
		{"dev", "was switched off", func(d *Device) {
			Do(w, beta.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: beta.ID, UserId: d.Person.ID})
		}},
		{"eve", "signed out", func(d *Device) { d.SignOut() }},
		{"finn", "signed out everywhere", func(d *Device) {
			Do(w, d.SignOutEverywhere, &pb.SignOutEverywhereRequest{})
		}},
		{"grace", "set a password", func(d *Device) { d.SetPassword("Four blue boats at anchor! 7") }},
		{"hugo", "had their address taken back", func(d *Device) {
			Do(w, beta.Admin().TakeBackAddress, &pb.TakeBackAddressRequest{
				TenantId: beta.ID, Address: "hugo@beta.example", ClientRequestId: randomHex(16),
			})
		}},
		{"iris", "closed their account", func(d *Device) {
			Do(w, d.DeleteMyAccount, &pb.DeleteMyAccountRequest{})
		}},
	} {
		d := appMember(beta, cause.name+"@example.com", cause.name+"@beta.example")
		appGroupMoves(beta, editors, []*Person{d.Person}, nil)
		in := d.Open(guide)
		Equal(t, "what "+cause.name+" is in the guide", in.Role, "Editor")
		d.Renew()
		d.Recently()

		cause.change(d)
		Equal(t, "that somebody is inside who "+cause.does, appIsIn(in), false)
		ended = append(ended, in)
		appHeardOf(t, guide, ended...)
		Equal(t, "a page for somebody who "+cause.does, appStatus(in), http.StatusFound)
		Equal(t, "that Dana is inside when somebody else "+cause.does, appIsIn(danas), true)
		Equal(t, "a page for Dana when somebody else "+cause.does, appStatus(danas), http.StatusOK)
	}

	// Beta's rule grows stricter, which ends what was opened under the old one. Both services stop before the guide was
	// told, and the ones in their place tell it.
	beta.Admin().SetRule(Members(AskedAgainAfter(12 * time.Hour)))
	Equal(t, "that Dana is inside after the rule grew stricter", appIsIn(danas), false)
	w.Restart()
	w.Restart()
	ended = append(ended, danas)
	appHeardOf(t, guide, ended...)

	// The guide is removed, and hears of that too. It has nothing to ask with any more.
	danas = dana.Open(guide)
	Do(w, beta.Admin().RemoveTenantApp, &pb.RemoveTenantAppRequest{TenantId: beta.ID, ClientId: guide.Client.GetClientId()})
	_, refused := guide.asksAbout(danas.Session, dana.Network)
	require.NotNil(t, refused, "an app that was removed got an answer")
	Equal(t, "the reason a removed app is refused with", refused.Reason, refusal.CredentialRefused)
	appHeardOf(t, guide, append(ended, danas)...)
	Equal(t, "a page of a removed app", appStatus(danas), http.StatusFound)
}

// appOpensAsItEnds has somebody say yes to an app at the very moment their place ends. Whichever comes first, nobody is
// inside afterwards.
func appOpensAsItEnds(t *testing.T, beta *Company, a *App) {
	t.Helper()
	w := beta.w
	kim := appMember(beta, "kim@example.com", "kim@beta.example")
	office := beta.Admin()
	asked, err := kim.asksFor(a, "/")
	require.NoError(t, err)
	revision := asked.ready().GetRevision()
	ends := &pb.SetMembershipEndRequest{TenantId: beta.ID, UserId: kim.Person.ID, EndsAt: timestamppb.New(w.Clock.Now())}
	type outcome struct {
		in      *Inside
		refused *Refusal
		err     error
	}
	both := AtOnce(w, 2, func(i int) outcome {
		if i == 0 {
			_, refused := Try(w, office.SetMembershipEnd, ends)
			return outcome{refused: refused}
		}
		to, refused := asked.decides(revision, true)
		if refused != nil {
			return outcome{refused: refused}
		}
		in, err := asked.lands(to)
		return outcome{in: in, err: err}
	})
	require.Nil(t, both[0].refused, "the place of somebody who opens an app did not end")
	switch opening := both[1]; {
	case opening.refused != nil:
		Equal(t, "the reason the opening was refused with", opening.refused.Reason, refusal.AppNotOpened)
	case opening.err != nil:
		t.Logf("the app got nothing for its code: %v", opening.err)
	default:
		Equal(t, "that somebody is inside whose place ended as they opened the app", appIsIn(opening.in), false)
	}
	Equal(t, "how many are inside "+a.name(), appOfCompany(t, a).GetStatus().GetOpenSessions(), int32(0))
	Equal(t, "what the door says to them", kim.CannotOpen(a).GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED)
}

// TestAGateStandsBeforeAToolWithNoSignIn puts one gate in front of dashboards that sign nobody in.
func TestAGateStandsBeforeAToolWithNoSignIn(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	ada := w.Product.Staff(identity.RoleAdmin)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	bob := acme.Founder
	omar := appMember(acme, "omar@example.com", "omar@acme.example")
	Do(w, omar.UpdateProfile, &pb.UpdateProfileRequest{Name: "Omar Odell"})
	carol := appMember(acme, "carol@example.com", "carol@acme.example")
	onCall := appGroup(ada, acme, "On call", omar.Person)
	boards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_GATE, ToRole(identity.RoleAdmin, "Admin"), ToGroup(onCall, "Editor"))
	plans := acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)
	const minute = time.Minute + time.Second // An answer of the service is used for a minute.
	reached := func() int64 { return boards.gate.Load().reached.Load() }
	// keptOut wants a page that somebody asks for to go to the sign-in, and the dashboards to hear nothing of it.
	keptOut := func(what string, in *Inside) {
		t.Helper()
		before := reached()
		Equal(t, "a page for "+what, appStatus(in), http.StatusFound)
		status, _ := in.Loads(func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") })
		Equal(t, "what a script is answered for "+what, status, http.StatusUnauthorized)
		Equal(t, "requests that reached the dashboards for "+what, reached(), before)
	}

	// Omar opens a page deep inside the dashboards, signs in, and is on that page. They know him by what the gate says.
	const deep = "/d/42?from=now-6h"
	asked, err := omar.asksFor(boards, deep)
	require.NoError(t, err)
	Equal(t, "requests that reached the dashboards before he was let in", reached(), int64(0))
	in := asked.opens()
	Equal(t, "what the dashboards are told", in.shown,
		appShown{Path: deep, User: omar.Person.ID, Name: "Omar Odell", Address: "omar@acme.example", Role: "Editor"})

	// His browser makes up the same headers, and the dashboards do not see them.
	status, text := in.Loads(func(r *http.Request) {
		for name, value := range map[string]string{
			appHeaders.User: bob.Person.ID, appHeaders.Name: "Bob", appHeaders.Address: "bob@acme.example", appHeaders.Role: "Admin",
		} {
			r.Header.Set(name, value)
		}
	})
	shown, err := appPage{status: status, text: text}.shown()
	require.NoError(t, err)
	Equal(t, "what the dashboards are told when his browser says otherwise", shown,
		appShown{Path: "/", User: omar.Person.ID, Name: "Omar Odell", Address: "omar@acme.example", Role: "Editor"})

	// Bob is Admin. Carol stands in no line: she reads so on the product's page, and nothing comes back to the gate.
	Equal(t, "what Bob is there", bob.Open(boards).Role, "Admin")
	before, back := reached(), boards.cameBack()
	Equal(t, "that a line fits Carol", carol.CannotOpen(boards).GetFits(), false)
	Equal(t, "requests of hers that reached the dashboards", reached(), before)
	Equal(t, "how often her browser was sent back to the gate", boards.cameBack(), back)

	// Whoever says no on that page is told by the gate that the tool is not open, and is not sent to sign in again.
	asked, err = bob.asksFor(boards, "/")
	require.NoError(t, err)
	to, refused := asked.decides(asked.ready().GetRevision(), false)
	require.Nil(t, refused)
	page, err := asked.follows(to)
	require.NoError(t, err)
	Equal(t, "the status after a no", page.status, http.StatusForbidden)
	Equal(t, "whose page he is on after a no", page.at.Hostname(), boards.Server.Name)
	if !strings.Contains(page.text, "This tool is not open to you") {
		t.Errorf("the gate does not say that the tool is not open: %s", page.says())
	}

	// Omar leaves the group. Within a minute the gate has asked, and lets nothing of his through.
	appGroupMoves(acme, onCall, nil, []*Person{omar.Person})
	w.Pass(minute)
	keptOut("somebody who left the group a minute ago", in)
	Equal(t, "how often the gate wrote that he is out", w.Log.Count("app_session_closed", "app_session_id", in.Session), 1)
	Equal(t, "that a line fits him", omar.CannotOpen(boards).GetFits(), false)

	// He is back in the group, and then an admin. With the role that a line gave him the opening ends, and the next one
	// has the new role.
	appGroupMoves(acme, onCall, []*Person{omar.Person}, nil)
	in = omar.Open(boards)
	Equal(t, "what he is once he is back in the group", in.Role, "Editor")
	doorsGivesRole(acme.Admin(), omar.Person, identity.RoleAdmin)
	w.Pass(minute)
	keptOut("somebody whose role changed a minute ago", in)

	// One opening lasts half an hour here. The answer says until when, and when to ask again.
	boards.changed(acme.Admin().Client, appLasts(1800))
	in = omar.Open(boards)
	Equal(t, "what he is as an admin", in.Role, "Admin")
	standing, refused := boards.asksAbout(in.Session, omar.Network)
	require.Nil(t, refused)
	Equal(t, "the answer about somebody who is inside", standing, &pb.CheckAppAccessResponse{
		Open: true, UserId: omar.Person.ID, Name: "Omar Odell", Address: "omar@acme.example", AppRole: "Admin",
		ExpiresAtMs: w.Clock.Now().Add(30 * time.Minute).UnixMilli(), AskAgainSeconds: 60,
	})
	w.Pass(29 * time.Minute)
	Equal(t, "a page in the last minute", appStatus(in), http.StatusOK)
	w.Pass(time.Minute)
	keptOut("somebody whose half hour is over", in)
	over := in
	in = omar.Open(boards)

	// A session of another app, one that is over and one that never was are answered alike, with nothing. Without the
	// app's own secret there is no answer.
	inPlans := omar.Open(plans)
	for what, session := range map[string]string{
		"another app": inPlans.Session, "an opening that is over": over.Session, "one that never was": randomHex(16),
	} {
		nothing, refused := boards.asksAbout(session, omar.Network)
		require.Nil(t, refused, what)
		Equal(t, "the answer about "+what, nothing, &pb.CheckAppAccessResponse{})
	}
	_, refused = boards.asksAboutWith(randomHex(16), in.Session, omar.Network)
	require.NotNil(t, refused, "a question with a wrong secret was answered")
	Equal(t, "the code a wrong secret is refused with", refused.Code, connect.CodeUnauthenticated)
	Equal(t, "the reason a wrong secret is refused with", refused.Reason, refusal.CredentialRefused)

	// Acme opens to three networks alone. Omar takes his laptop into another: the gate passes that on, and he is out
	// for as long as he is there.
	acme.Admin().SetRule(Members(From(bob.Network+"/32", omar.Network+"/32", carol.Network+"/32")))
	in = omar.Open(boards)
	home := omar.Network
	omar.Network = w.newNetwork()
	keptOut("somebody in a network that Acme does not take", in)
	Equal(t, "what Acme's door says in that network", omar.CannotOpen(boards).GetDoor(), pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK)
	omar.Network = home
	Equal(t, "a page once he is home again", appStatus(in), http.StatusOK)

	// The service answers the gate no more. Whoever is inside stays, by the last answer, and nobody new comes in.
	asked, err = bob.asksFor(boards, "/")
	require.NoError(t, err)
	to, refused = asked.decides(asked.ready().GetRevision(), true)
	require.Nil(t, refused)
	boards.away.Store(true)
	page, err = asked.follows(to)
	require.NoError(t, err)
	Equal(t, "the status for somebody new while the service is away", page.status, http.StatusServiceUnavailable)
	if !strings.Contains(page.text, "Nobody can sign in at the moment") {
		t.Errorf("the gate does not say why nobody comes in: %s", page.says())
	}
	w.Pass(minute)
	for range 3 {
		Equal(t, "a page for Omar while the service is away", appStatus(in), http.StatusOK)
	}
	Equal(t, "how often the gate wrote that the service is away", w.Log.Count("identity_service_away", "tool", boards.slug), 1)

	// Omar is switched off meanwhile, which the gate cannot know. It asks as soon as it gets an answer again.
	Do(w, acme.Admin().SuspendTenantMember, &pb.SuspendTenantMemberRequest{TenantId: acme.ID, UserId: omar.Person.ID})
	w.Pass(5 * time.Minute)
	Equal(t, "a page for somebody who was switched off, while the service is away", appStatus(in), http.StatusOK)
	boards.away.Store(false)
	w.Pass(5 * time.Second)
	keptOut("somebody who was switched off, once the service is back", in)
	Equal(t, "how often the gate wrote that the service is back", w.Log.Count("identity_service_back", "tool", boards.slug), 1)

	// The last answer is good until the opening would end by itself, and not a moment longer.
	appGroupMoves(acme, onCall, []*Person{carol.Person}, nil)
	in = carol.Open(boards)
	Equal(t, "what Carol is once she is in the group", in.Role, "Editor")
	boards.away.Store(true)
	w.Pass(29 * time.Minute)
	Equal(t, "a page for Carol in her last minute, while the service is away", appStatus(in), http.StatusOK)
	w.Pass(time.Minute)
	keptOut("somebody whose half hour ends while the service is away", in)
	boards.away.Store(false)

	// Bob's page asks for a thousand things within a minute, many of them at once. The gate asks the service once.
	bob.Recently()
	in = bob.Open(boards)
	w.Pass(minute)
	before = reached()
	questions := boards.callsTo(identityv1connect.IdentityServiceCheckAppAccessProcedure)
	const together, each = 25, 20
	for range 2 {
		for _, failed := range AtOnce(w, together, func(int) error {
			for range each {
				page, err := in.load()
				if err != nil {
					return err
				}
				if page.status != http.StatusOK {
					return fmt.Errorf("one of many pages has status %d", page.status)
				}
			}
			return nil
		}) {
			require.NoError(t, failed)
		}
		w.Pass(30 * time.Second)
	}
	Equal(t, "requests that reached the dashboards", reached()-before, int64(2*together*each))
	Equal(t, "how often the gate asked for them", boards.callsTo(identityv1connect.IdentityServiceCheckAppAccessProcedure)-questions, 1)
}

// appYes says yes to an app that asks, and returns where the browser is sent with that.
func appYes(t *testing.T, asked *appAsk) string {
	t.Helper()
	to, refused := asked.decides(asked.ready().GetRevision(), true)
	require.Nil(t, refused)
	return to
}

// appReads opens one address in a browser that goes nowhere from there by itself.
func appReads(t *testing.T, b *appBrowser, address string) appPage {
	t.Helper()
	r, err := b.asks(address, nil, nil)
	require.NoError(t, err)
	page, err := b.sends(b.client, r)
	require.NoError(t, err)
	return page
}

// appHanded reads the page that brings an answer to an app that speaks SAML, and stops before it posts itself. It
// returns where the answer goes, and what is posted there.
func appHanded(t *testing.T, b *appBrowser, address string) (to string, form url.Values) {
	t.Helper()
	page := appReads(t, b, address)
	require.Equal(t, http.StatusOK, page.status, page.says())
	to, form, err := postedOn(strings.NewReader(page.text))
	require.NoError(t, err)
	return to, form
}

// TestAnAppThatSpeaksOnlySaml has a company add an app that knows SAML alone.
func TestAnAppThatSpeaksOnlySaml(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := appMember(acme, "alice@example.com", "alice@acme.example")
	Do(w, alice.UpdateProfile, &pb.UpdateProfileRequest{Name: "Alice Adams"})
	carol := appMember(acme, "carol@example.com", "carol@acme.example")
	fay := w.Person("fay@example.com").SignUp()

	// Bob adds the expenses by what their metadata says, with lines as for any app. The travel desk knows people by their
	// address, and has none of its own where it could be told of a sign-out.
	expenses := acme.Admin().AddApp("Expenses", pb.AppKind_APP_KIND_SAML,
		ToUser(alice.Person.ID, "Editor"), ToRole(identity.RoleMember, "Reader"))
	saml := expenses.site.saml
	Equal(t, "what is kept of the app's metadata", expenses.Client.GetSettings().GetApp().GetSaml(), &pb.SamlApp{
		EntityId: saml.entity(), AcsUrls: []string{expenses.Server.URL + appBack}, NameId: apps.NameIDAccount,
		CertificatePem: saml.certificate,
	})
	travel := acme.Admin().AddApp("Travel", pb.AppKind_APP_KIND_SAML, Untold, func(s *pb.OIDCClientSettings) {
		s.App.Saml.NameId = apps.NameIDAddress
	})
	_, copied := acme.Admin().newApp("Copy", pb.AppKind_APP_KIND_SAML)
	copied.App.Saml.EntityId = saml.entity()
	Refused(w, acme.Admin().SetTenantApp, appNew(acme, copied), connect.CodeAlreadyExists, refusal.AppEntityTaken)
	Equal(t, "that the travel desk is answered by another issuer", travel.site.saml.service() != saml.service(), true)

	// Alice asks for a page deep inside the app, and Acme's door is asked. She lands on that page, and the app knows her
	// as Acme does.
	asked, err := alice.asksFor(expenses, "/reports/7")
	require.NoError(t, err)
	shown, refused := asked.read()
	require.Nil(t, refused)
	Equal(t, "the name of the app", shown.GetClientName(), "Expenses")
	Equal(t, "whose app it is", shown.GetTenantId(), acme.ID)
	Equal(t, "what she would be there", shown.GetAppRole(), "Editor")
	in := asked.opens()
	Equal(t, "whom the app let in", in.shown, appShown{
		Path: "/reports/7", User: alice.Person.ID, Name: "Alice Adams", Address: "alice@acme.example", Role: "Editor",
	})
	Equal(t, "what the answer says of her", slices.Sorted(maps.Keys(in.said)), []string{"app_role", "email", "name"})
	Equal(t, "that the session it names is open", appIsIn(in), true)
	travels := alice.Open(travel)
	Equal(t, "whom the travel desk knows her as", travels.User, "alice@acme.example")

	// Carol starts from her list. It leads to the app, which then asks for her itself: no answer comes to an app that
	// asked for none.
	mine := appsOf(carol)
	Equal(t, "Carol's apps", appLines(mine), []string{`Expenses of Acme as "Reader"`, `Travel of Acme as ""`})
	began := len(expenses.Server.Asked(appSignIn))
	page, err := carol.browser().opens(mine[0].GetLaunchUrl())
	require.NoError(t, err)
	require.NotEmpty(t, page.request, page.says())
	Equal(t, "how often the app asked for her", len(expenses.Server.Asked(appSignIn))-began, 1)
	carols := (&appAsk{d: carol, a: expenses, b: carol.browser(), request: page.request, at: page.at}).opens()
	Equal(t, "what Carol is there", carols.Role, "Reader")

	// Fay is a stranger to Acme, and the app hears nothing of her.
	Equal(t, "what the door says to a stranger", fay.CannotOpen(expenses).GetDoor(),
		pb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER)

	// The address of Alice's next answer gives Carol's browser nothing, and hers the answer all the same. With her yes
	// the session she had there is over.
	asked, err = alice.asksFor(expenses, "/")
	require.NoError(t, err)
	at := appYes(t, asked)
	ended := []*Inside{in}
	over := func(what string, page appPage) {
		t.Helper()
		Equal(t, "whose page "+what+" ends on", page.at.Host, harbour.Host)
		Equal(t, "the status of "+what, page.status, http.StatusBadRequest)
		if !strings.Contains(page.text, "start again from the app") {
			t.Errorf("%s does not say what to do: %s", what, page.says())
		}
	}
	over("her answer in Carol's browser", appReads(t, carol.browser(), at))
	to, form := appHanded(t, asked.b, at)
	over("her answer read again", appReads(t, asked.b, at))

	// It goes to the one address in the metadata, and is for this app and for this request.
	Equal(t, "where the answer goes", to, expenses.Server.URL+appBack)
	answer, err := samlTop(form.Get("SAMLResponse"))
	require.NoError(t, err)
	certificates, err := saml.shownNow(t.Context())
	require.NoError(t, err)
	require.Len(t, certificates, 1)
	// Each app of a company knows the service by a name of its own.
	_, err = travel.site.saml.reads(form.Get("SAMLResponse"), samlWord(answer, "InResponseTo"), certificates)
	require.ErrorContains(t, err, "from somebody else")
	_, err = saml.reads(form.Get("SAMLResponse"), "_"+randomHex(16), certificates)
	require.ErrorContains(t, err, "to another request")

	// It is good for two minutes. The session it is for goes on without anybody in it, until she opens the app again.
	w.Pass(2 * time.Minute)
	posts, err := asked.b.asks(to, form, asked.at)
	require.NoError(t, err)
	late, err := asked.b.leads(posts)
	require.NoError(t, err)
	Equal(t, "the app's page for an answer of two minutes ago", late.status, http.StatusForbidden)
	if !strings.Contains(late.text, "not of now") {
		t.Errorf("the app refuses the answer for another reason: %s", late.says())
	}
	nobodys := &Inside{
		App: expenses, Device: alice, User: alice.Person.ID, Session: samlWord(samlAt(answer, "Assertion", "AuthnStatement"), "SessionIndex"),
	}

	// A request that is signed by the app, says what the app registered and was made just now is taken. None of the others
	// gets as far as a question, and nothing of them is on the page they end on.
	request := func(by *appSAML, before string, change func(asks *etree.Element)) string {
		t.Helper()
		asks := saml.opening("_" + randomHex(16))
		change(asks)
		tree := etree.NewDocument()
		tree.SetRoot(asks)
		text, err := tree.WriteToString()
		require.NoError(t, err)
		address, err := by.signs([]byte(before+text), expenses.atService(expenses.samlPath(apps.SAMLSSOPath)), "state")
		require.NoError(t, err)
		return address
	}
	says := func(attribute, value string) string {
		t.Helper()
		return request(saml, "", func(asks *etree.Element) { asks.CreateAttr(attribute, value) })
	}
	asItIs := func(*etree.Element) {}
	good, another := request(saml, "", asItIs), request(saml, "", asItIs)
	page, err = alice.browser().opens(good)
	require.NoError(t, err)
	require.NotEmpty(t, page.request, page.says())
	unsigned, _, _ := strings.Cut(another, "&SigAlg=")
	altered, _, _ := strings.Cut(another, "&Signature=")
	_, itsSignature, _ := strings.Cut(good, "&Signature=")
	back := expenses.cameBack()
	for what, address := range map[string]string{
		"a request signed by somebody else": request(newAppSAML(expenses), "", asItIs),
		"a request that nobody signed":      unsigned,
		"a request altered after it was":    altered + "&Signature=" + itsSignature,
		"a request with a document type":    request(saml, `<!DOCTYPE zyxw [<!ENTITY zyxw "zyxw">]>`, asItIs),
		"a request that is an hour old":     says("IssueInstant", w.Clock.Now().UTC().Add(-time.Hour).Format(time.RFC3339)),
		"a request for another address":     says("Destination", expenses.atService(expenses.samlPath(apps.SAMLSLOPath))),
		"a request to answer elsewhere":     says("AssertionConsumerServiceURL", expenses.Server.URL+"/zyxw"),
		"a request of an app nobody added": request(saml, "", func(asks *etree.Element) {
			samlAt(asks, "Issuer").SetText("https://zyxw.example/saml")
		}),
	} {
		page, err := alice.browser().opens(address)
		require.NoError(t, err)
		Equal(t, "whose page "+what+" ends on", page.at.Host, harbour.Host)
		Equal(t, "the status of "+what, page.status, http.StatusBadRequest)
		Equal(t, "a question to decide about, for "+what, page.request, "")
		for _, word := range []string{"zyxw", "Expenses", expenses.Server.Name} {
			if strings.Contains(page.text, word) {
				t.Errorf("the page for %s repeats %q", what, word)
			}
		}
	}
	Equal(t, "browsers that came back to the app", expenses.cameBack(), back)

	// Alice signs out in the app. That ends her session there and nothing else of hers, and the app shows its own page.
	in = alice.Open(expenses)
	ended = append(ended, nobodys, in)
	left, err := in.signsOut()
	require.NoError(t, err)
	Equal(t, "where she is once she signed out of the app", left.at.String(), expenses.Server.URL+appLeft)
	Equal(t, "the status of that page", left.status, http.StatusOK)
	Equal(t, "that she is inside the app she signed out of", appIsIn(in), false)
	Equal(t, "that she is inside the travel desk", appIsIn(travels), true)
	alice.Renew()
	appHeardOf(t, expenses, ended...)

	// The travel desk has no address for the answer to that, so she ends on a page of the product's.
	left, err = travels.signsOut()
	require.NoError(t, err)
	Equal(t, "where she is once she signed out of the travel desk", left.at.Host+left.at.Path, harbour.Host+apps.SignedOutPath)
	Equal(t, "that she is inside the travel desk she signed out of", appIsIn(travels), false)

	// Carol's place ends while the expenses answer with an error. The service says so again until they take its word, which
	// is signed. The travel desk is told nothing, and keeps her page until its own session ends.
	leaves := carol.Open(travel)
	expenses.Server.Is(Failing)
	guestEnds(acme.Admin(), carol.Person, timestamppb.New(w.Clock.Now()))
	for _, one := range []*Inside{carols, leaves} {
		Equal(t, "that Carol is inside "+one.App.name()+" once her place is over", appIsIn(one), false)
	}
	w.Settle()
	Equal(t, "since when the expenses take no word", appOfCompany(t, expenses).GetStatus().GetTellingFailsSinceMs(), w.Clock.Now().UnixMilli())
	expenses.Server.Is(Well)
	w.Pass(5 * time.Second)
	ended = append(ended, carols)
	appHeardOf(t, expenses, ended...)
	Equal(t, "a page of the expenses once they were told", appStatus(carols), http.StatusFound)
	Equal(t, "how the expenses are doing", appOfCompany(t, expenses).GetStatus(), &pb.AppStatus{ClosesBy: apps.ClosesTold})
	Equal(t, "a page of the travel desk, which was not told", appStatus(leaves), http.StatusOK)
	Equal(t, "how many are inside the travel desk", appOfCompany(t, travel).GetStatus().GetOpenSessions(), int32(0))

	// Acme's apps get another key. For an hour their metadata has the certificates of both, and only the new one signs.
	changes := &pb.AdminRotateProjectSAMLKeyRequest{ProjectId: harbour.ID, TenantId: acme.ID, OverlapSeconds: 3600}
	changed := Do(w, w.Staffed().AdminRotateProjectSAMLKey, changes)
	both, err := saml.shownNow(t.Context())
	require.NoError(t, err)
	require.Len(t, both, 2)
	Equal(t, "the certificate shown first", samlidp.CertificateFingerprint(both[0].Raw), changed.GetCertificateSha256())
	Equal(t, "that the one before is shown beside it", both[1].Equal(certificates[0]), true)
	Equal(t, "until when it is", changed.GetPreviousPublishedUntilMs(), w.Clock.Now().Add(time.Hour).UnixMilli())
	Refused(w, w.Staffed().AdminRotateProjectSAMLKey, changes, connect.CodeFailedPrecondition, refusal.SAMLKeyOverlaps)
	asked, err = alice.asksFor(expenses, "/")
	require.NoError(t, err)
	_, form = appHanded(t, asked.b, appYes(t, asked))
	answer, err = samlTop(form.Get("SAMLResponse"))
	require.NoError(t, err)
	_, err = saml.reads(form.Get("SAMLResponse"), samlWord(answer, "InResponseTo"), both[1:])
	require.ErrorContains(t, err, "did not sign it")
	read, err := saml.reads(form.Get("SAMLResponse"), samlWord(answer, "InResponseTo"), both[:1])
	require.NoError(t, err)
	Equal(t, "whom an answer signed with the new key lets in", read.who.User, alice.Person.ID)
	Equal(t, "what she is there after the change", alice.Open(expenses).Role, "Editor")

	// After the hour the new one is left alone, and Carol's page at the travel desk is gone too.
	w.Pass(time.Hour)
	alone, err := saml.shownNow(t.Context())
	require.NoError(t, err)
	require.Len(t, alone, 1)
	Equal(t, "that the certificate that is left is the new one", alone[0].Equal(both[0]), true)
	Equal(t, "a page of the travel desk after an hour", appStatus(leaves), http.StatusFound)
	appHeardOf(t, travel)
}

// appsStand are the apps on an owner's list in its order: how many are inside each, and by what it learns that somebody
// left.
func appsStand(listed []*pb.OIDCClient) []string {
	stand := make([]string, len(listed))
	for i, one := range listed {
		stand[i] = fmt.Sprintf("%s: %d inside, %s",
			one.GetSettings().GetName(), one.GetStatus().GetOpenSessions(), cmp.Or(one.GetStatus().GetClosesBy(), "nothing"))
	}
	return stand
}

// TestACompanySeesWhichAppsWouldKeepSomebody lists how each app learns that a session ended.
func TestACompanySeesWhichAppsWouldKeepSomebody(t *testing.T) {
	t.Parallel()
	w := appWorld(t)
	harbour := w.Product
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	alice := appMember(acme, "alice@example.com", "alice@acme.example")
	carol := appMember(acme, "carol@example.com", "carol@acme.example")
	wiki := acme.Admin().AddApp("Wiki", pb.AppKind_APP_KIND_OIDC)
	boards := acme.Admin().AddApp("Dashboards", pb.AppKind_APP_KIND_GATE)
	notes := acme.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC, Untold)
	forms := acme.Admin().AddApp("Forms", pb.AppKind_APP_KIND_OIDC, Untold)
	acme.Admin().AddApp("Plans", pb.AppKind_APP_KIND_OIDC)
	status := harbour.AddApp("Status", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	stand := func() []string {
		t.Helper()
		return appsStand(Do(w, acme.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: acme.ID}).GetClients())
	}

	// Two of them have an address to be told at, and one stands behind a gate. Nobody saw any of that at work yet, so the
	// list has nothing to say of it.
	Equal(t, "Acme's apps before anybody opened one", stand(), []string{
		"Dashboards: 0 inside, nothing", "Forms: 0 inside, nothing", "Notes: 0 inside, nothing", "Plans: 0 inside, nothing",
		"Wiki: 0 inside, nothing",
	})

	// Alice opens four of them, Carol two, and both open one of the product's. The gate asks about Alice before it shows
	// her a page, and the notes renew. The wiki was sent no word so far, and the forms do nothing at all.
	alice.Open(wiki)
	alice.Open(boards)
	Equal(t, "a renewal of the notes", alice.Open(notes).Renewed(), "")
	alice.Open(forms)
	alice.Open(status)
	inWiki, inForms := carol.Open(wiki), carol.Open(forms)
	carol.Open(status)
	Equal(t, "Acme's apps with people inside", stand(), []string{
		"Dashboards: 1 inside, asks", "Forms: 2 inside, nothing", "Notes: 1 inside, renews", "Plans: 0 inside, nothing",
		"Wiki: 2 inside, nothing",
	})
	Equal(t, "how the product's app is doing", appOfProduct(t, status).GetStatus(), &pb.AppStatus{OpenSessions: 2})

	// Carol signs out. The wiki takes the word and shows her nothing more. The forms hear of nothing, and go on showing her
	// what is inside: that is what the list says of them.
	carol.SignOut()
	w.Settle()
	Equal(t, "Acme's apps once Carol signed out", stand(), []string{
		"Dashboards: 1 inside, asks", "Forms: 1 inside, nothing", "Notes: 1 inside, renews", "Plans: 0 inside, nothing",
		"Wiki: 1 inside, told",
	})
	Equal(t, "a page of the wiki for Carol", appStatus(inWiki), http.StatusFound)
	Equal(t, "a page of the forms for Carol", appStatus(inForms), http.StatusOK)

	// The product's own app is on the product's list, and none of Acme's is.
	products := Do(w, harbour.signedInOwner().ListProjectOIDCClients, &pb.ListProjectOIDCClientsRequest{ProjectId: harbour.ID})
	Equal(t, "the product's apps", appsStand(products.GetClients()), []string{"Status: 1 inside, told"})

	// Bob puts the forms behind a gate, which puts everybody out. From the first question of the gate on they ask.
	forms.changed(acme.Admin().Client, forms.behindAGate)
	Equal(t, "the forms before their gate asked", appsStand([]*pb.OIDCClient{appOfCompany(t, forms)}), []string{"Forms: 0 inside, nothing"})
	alice.Open(forms)
	Equal(t, "the forms once their gate asked", appsStand([]*pb.OIDCClient{appOfCompany(t, forms)}), []string{"Forms: 1 inside, asks"})

	// The wiki begins to answer with an error, and Alice signs out. The list says since when it takes no word, and keeps
	// saying so. After a day it says of no app any more how it learns that somebody left, as none was seen to.
	wiki.Server.Is(Failing)
	alice.SignOut()
	w.Settle()
	since := w.Clock.Now()
	for range 2 {
		failing := appOfCompany(t, wiki).GetStatus()
		Equal(t, "how many are inside the wiki", failing.GetOpenSessions(), int32(0))
		Equal(t, "since when the wiki takes no word", failing.GetTellingFailsSinceMs(), since.UnixMilli())
		w.Pass(time.Hour)
	}
	for _, other := range []*App{boards, notes, forms} {
		Equal(t, "since when "+other.name()+" takes no word", appOfCompany(t, other).GetStatus().GetTellingFailsSinceMs(), int64(0))
	}
	w.Pass(Day)
	Equal(t, "Acme's apps after a day", stand(), []string{
		"Dashboards: 0 inside, nothing", "Forms: 0 inside, nothing", "Notes: 0 inside, nothing", "Plans: 0 inside, nothing",
		"Wiki: 0 inside, nothing",
	})
	Equal(t, "how the wiki is doing after a day", appOfCompany(t, wiki).GetStatus(), &pb.AppStatus{TellingFailsSinceMs: since.UnixMilli()})

	// It answers again, and somebody new comes in and signs out. With the word it takes, it is an app that is told.
	wiki.Server.Is(Well)
	dan := appMember(acme, "dan@example.com", "dan@acme.example")
	inWiki = dan.Open(wiki)
	dan.SignOut()
	w.Settle()
	Equal(t, "how the wiki is doing once it takes words again", appOfCompany(t, wiki).GetStatus(), &pb.AppStatus{ClosesBy: apps.ClosesTold})
	Equal(t, "a page of the wiki for Dan", appStatus(inWiki), http.StatusFound)
}
