//go:build e2e || load

package ways

import (
	"crypto/ecdsa"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// App is another app that people open with their login. Its server stands in Outside and speaks OpenID Connect or SAML,
// or it is a tool with no sign-in at all, behind a gate.
type App struct {
	w *World
	// Company is whose app it is, and nil for the product's own.
	Company *Company
	Server  *Server
	Client  *pb.OIDCClient
	Secret  string

	product *Product
	// slug is its name as an address has it. A gate knows its tool by it.
	slug string
	// site is its own server, and gate what stands before a tool that signs nobody in. An app has one of them at a time.
	site *appSite
	gate atomic.Pointer[appGate]
	// known is what its server knows of Client and Secret, which answers browsers while a test changes them.
	known atomic.Pointer[appKnows]
	// away is set while neither its server nor its gate reaches the service.
	away atomic.Bool

	// mu guards what the calls of its server count.
	mu      sync.Mutex
	calls   map[string]int
	made    int
	network string
}

// appKnows is what an app's server knows of itself.
type appKnows struct {
	id, secret, scopes string
	// lasts is how long its own session is.
	lasts time.Duration
}

// Inside is one browser inside one app.
type Inside struct {
	App    *App
	Device *Device
	// User is who the app was told, by its own words for it.
	User    string
	Address string
	Role    string
	// Session names the app's session at the service, and Token is what a gate or a browser shows for it.
	Session string
	Token   string
	Renews  string

	// shown is the page they arrived at.
	shown appShown
	// access opens their profile, and said is what the app was told of them when they came: the claims of its ID token,
	// or the attributes of its assertion. A gate keeps both to itself.
	access string
	said   map[string]any
}

// Allowing changes the settings of an app, such as who may open it.
type Allowing func(*pb.OIDCClientSettings)

// ToEveryone lets every member open it, as role. The first line that fits somebody decides, so lines are given in the
// order they are to be read.
func ToEveryone(role string) Allowing {
	return func(s *pb.OIDCClientSettings) {
		s.App.Access = append(s.App.Access, &pb.AppAccess{Who: &pb.AppAccess_Everyone{Everyone: true}, AppRole: role})
	}
}

// ToGroup lets the members of a group open it, as role.
func ToGroup(groupID, role string) Allowing {
	return func(s *pb.OIDCClientSettings) {
		s.App.Access = append(s.App.Access, &pb.AppAccess{Who: &pb.AppAccess_GroupId{GroupId: groupID}, AppRole: role})
	}
}

// ToRole lets members open it who have at least a role in the company, as role.
func ToRole(least, role string) Allowing {
	return func(s *pb.OIDCClientSettings) {
		s.App.Access = append(s.App.Access, &pb.AppAccess{Who: &pb.AppAccess_LeastRole{LeastRole: least}, AppRole: role})
	}
}

// ToUser lets one account open it, as role.
func ToUser(userID, role string) Allowing {
	return func(s *pb.OIDCClientSettings) {
		s.App.Access = append(s.App.Access, &pb.AppAccess{Who: &pb.AppAccess_UserId{UserId: userID}, AppRole: role})
	}
}

// ToNobody takes every line away. The lines that are given after it are then the only ones.
func ToNobody(s *pb.OIDCClientSettings) { s.App.Access = []*pb.AppAccess{} }

// Untold is an app that has no address to be told at when a session ends. It gets a renewal token in place of that.
func Untold(s *pb.OIDCClientSettings) { s.App.SignOutUrl = "" }

// AddApp adds an app of the company's own, with a server at "<name>.<its domain>". Everyone in the company may open it,
// unless a line is given. A gate stands before the tool of an app that has one: the gate that ships, and a proxy that
// asks it about every request.
func (v *Visit) AddApp(name string, kind pb.AppKind, allowing ...Allowing) *App {
	v.w.T.Helper()
	a, settings := v.newApp(name, kind, allowing...)
	made := Do(v.w, v.SetTenantApp, &pb.SetTenantAppRequest{
		TenantId: v.Company.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings, ClientRequestId: randomHex(16),
	})
	a.registered(made.GetClient(), made.GetClientSecret())
	return a
}

// newApp is an app of the company's that nobody registered yet, and the settings to register it with.
func (v *Visit) newApp(name string, kind pb.AppKind, allowing ...Allowing) (*App, *pb.OIDCClientSettings) {
	v.w.T.Helper()
	return v.Company.product.newApp(v.Company, name, kind, allowing)
}

// AddApp adds an app of the product's own, as its owner.
func (p *Product) AddApp(name string, kind pb.AppKind, allowing ...Allowing) *App {
	p.w.T.Helper()
	a, settings := p.newApp(nil, name, kind, allowing)
	made := Do(p.w, p.signedInOwner().CreateProjectOIDCClient, &pb.CreateProjectOIDCClientRequest{
		ProjectId: p.ID, Type: pb.OIDCClientType_OIDC_CLIENT_TYPE_CONFIDENTIAL, Settings: settings,
	})
	a.registered(made.GetClient(), made.GetClientSecret())
	return a
}

// newApp puts the server of an app up, and returns it with the settings it is registered with. of is the company whose
// it is, and nil for one of the product's own.
func (p *Product) newApp(of *Company, name string, kind pb.AppKind, allowing []Allowing) (*App, *pb.OIDCClientSettings) {
	p.w.T.Helper()
	p.opensApps(kind)
	domain := site(p.Name)
	if of != nil {
		domain = site(appSlug(of.Name))
		if len(of.Domains) > 0 {
			domain = of.Domains[0]
		}
	}
	a := &App{w: p.w, Company: of, product: p, slug: appSlug(name), calls: map[string]int{}}
	a.site = &appSite{a: a, began: map[string]appBegan{}, inside: map[string]*appSession{}, taken: map[string]bool{}}
	a.Server = p.w.Outside.Serve(a.slug+"."+domain, appFront{a})

	s := &pb.OIDCClientSettings{
		Name: name,
		App:  &pb.AppSettings{Kind: kind, LaunchUrl: a.Server.URL + "/", SignOutUrl: a.Server.URL + appSignedOut},
	}
	switch kind {
	case pb.AppKind_APP_KIND_SAML:
		a.site.saml = newAppSAML(a)
		s.App.Saml = &pb.SamlApp{
			EntityId: a.site.saml.entity(), AcsUrls: []string{a.Server.URL + appBack}, NameId: apps.NameIDAccount,
			CertificatePem: a.site.saml.certificate,
		}
	case pb.AppKind_APP_KIND_GATE:
		a.behindAGate(s)
	default:
		s.RedirectUris = []string{a.Server.URL + appBack}
		s.PostLogoutRedirectUris = []string{a.Server.URL + appLeft}
		s.Scopes = []string{apps.ScopeOpenID, apps.ScopeProfile, apps.ScopeEmail, apps.ScopeGroups, apps.ScopeRoles}
		s.RequirePkce = true
	}
	for _, change := range allowing {
		change(s)
	}
	if s.GetApp().GetAccess() == nil {
		ToEveryone("")(s)
	}
	return a, s
}

// behindAGate sets an app to be a tool behind a gate. It then signs nobody in, and is told nothing, as its gate asks.
func (a *App) behindAGate(s *pb.OIDCClientSettings) {
	s.RedirectUris = []string{a.Server.URL + a.gatePath() + appBack}
	s.PostLogoutRedirectUris = []string{a.Server.URL}
	s.Scopes = []string{apps.ScopeOpenID, apps.ScopeProfile, apps.ScopeEmail}
	s.RequirePkce = true
	s.App.Kind, s.App.SignOutUrl = pb.AppKind_APP_KIND_GATE, ""
}

// appSlug is a name as an address has it: "Deploy Board" is "deploy-board".
func appSlug(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}), "-")
}

// opensApps has the product serve what apps read of it, as its owner does before the first of them is added. One that
// speaks SAML needs a key of the product's own too, which the host's staff make.
func (p *Product) opensApps(kind pb.AppKind) {
	p.w.T.Helper()
	if !p.hasPage(apps.DiscoveryPath) {
		p.SetSetting("oidc_provider.enabled", true)
	}
	if kind != pb.AppKind_APP_KIND_SAML || p.hasPage(apps.SAMLMetaPath) {
		return
	}
	Do(p.w, p.w.Staffed().AdminRotateProjectSAMLKey, &pb.AdminRotateProjectSAMLKeyRequest{ProjectId: p.ID})
	p.SetSetting("saml_idp.key_source", "project")
	p.SetSetting("saml_idp.enabled", true)
}

// hasPage says whether the product serves a page to everybody. One that is not there is one it has turned off.
func (p *Product) hasPage(path string) bool {
	p.w.T.Helper()
	r, err := http.NewRequestWithContext(p.w.T.Context(), http.MethodGet, "https://"+p.Host+path, http.NoBody)
	if err != nil {
		p.w.T.Fatalf("asking %s for %s: %v", p.Name, path, err)
	}
	r.Header.Set("X-Forwarded-For", p.w.newNetwork())
	res, err := (&http.Client{Transport: p.w.transport(nil), Timeout: answersWithin}).Do(r)
	if err != nil {
		p.w.T.Fatalf("asking %s for %s: %v", p.Name, path, withoutAddress(err))
	}
	_ = res.Body.Close() // Only its status is of use.
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotFound {
		p.w.T.Fatalf("%s answers for %s with status %d", p.Name, path, res.StatusCode)
	}
	return res.StatusCode == http.StatusOK
}

// name is what the app is called.
func (a *App) name() string { return a.Client.GetSettings().GetName() }

// registered keeps what the service answered to whoever registered the app, and puts its gate up where it has one.
func (a *App) registered(client *pb.OIDCClient, secret string) {
	a.w.T.Helper()
	if client.GetClientId() == "" || (secret == "") != (client.GetType() == pb.OIDCClientType_OIDC_CLIENT_TYPE_PUBLIC) {
		a.w.T.Fatalf("%s was registered as %s and got a secret: %t", client.GetSettings().GetName(), inWords(client), secret != "")
	}
	a.takes(client, secret)
}

// takes keeps the app as the service has it now. secret is empty where it stayed what it was. A gate reads its secret
// when it starts, so a new one starts it again: the cookies it gave out stay good.
func (a *App) takes(client *pb.OIDCClient, secret string) {
	a.w.T.Helper()
	a.Client = client
	if secret != "" {
		a.w.secret("the secret of "+a.name(), secret)
		a.Secret = secret
	}
	settings := client.GetSettings()
	a.known.Store(&appKnows{
		id: client.GetClientId(), secret: a.Secret, scopes: strings.Join(settings.GetScopes(), " "),
		lasts: time.Duration(settings.GetApp().GetSessionSeconds()) * time.Second,
	})
	if settings.GetApp().GetKind() == pb.AppKind_APP_KIND_GATE && (secret != "" || a.gate.Load() == nil) {
		a.gated()
	}
}

// changed saves other settings of the app, as whoever by is.
func (a *App) changed(by Client, allowing ...Allowing) *pb.OIDCClient {
	a.w.T.Helper()
	settings := a.asSet(allowing...)
	if a.Company == nil {
		a.takes(Do(a.w, by.UpdateProjectOIDCClient, &pb.UpdateProjectOIDCClientRequest{
			ProjectId: a.product.ID, ClientId: a.Client.GetClientId(), ExpectedRevision: a.Client.GetRevision(), Settings: settings,
		}).GetClient(), "")
	} else {
		a.takes(Do(a.w, by.SetTenantApp, &pb.SetTenantAppRequest{
			TenantId: a.Company.ID, ClientId: a.Client.GetClientId(), ExpectedRevision: a.Client.GetRevision(), Settings: settings,
		}).GetClient(), "")
	}
	return a.Client
}

// asSet is a copy of the app's settings, changed.
func (a *App) asSet(allowing ...Allowing) *pb.OIDCClientSettings {
	settings := proto.CloneOf(a.Client.GetSettings())
	for _, change := range allowing {
		change(settings)
	}
	return settings
}

// signInAt is where the app begins a sign-in, also for somebody who is inside, that comes back to a page of its own.
func (a *App) signInAt(path string) string {
	if a.gate.Load() != nil {
		return a.Server.URL + a.gatePath() + "/start?back=" + url.QueryEscape(path)
	}
	return a.Server.URL + appSignIn + "?back=" + url.QueryEscape(path)
}

// cameBack is how many browsers the service sent to the app with an answer.
func (a *App) cameBack() int {
	return len(a.Server.Asked(appBack)) + len(a.Server.Asked(a.gatePath()+appBack))
}

// Open opens the app in the device's browser with the login it has, and wants to be in. Where its door asks for more,
// the keys are proved as it asks for them, and a key it does not ask for fails the test. Consent is given.
func (d *Device) Open(a *App, keys ...Key) *Inside {
	d.w.T.Helper()
	q, err := d.asksFor(a, "/")
	if err != nil {
		d.w.T.Fatalf("opening %s: %v", a.name(), err)
	}
	return q.opens(keys...)
}

// CannotOpen tries to open the app and must not get in. It returns what the page says, for what is missing or why.
//
// Where nothing is wrong but the age of the sign-in, the service refuses to show the request, and what is returned has
// only the steps of that refusal.
func (d *Device) CannotOpen(a *App) *pb.GetOIDCAuthorizationResponse {
	d.w.T.Helper()
	before := a.cameBack()
	q, err := d.asksFor(a, "/")
	if err != nil {
		d.w.T.Fatalf("opening %s: %v", a.name(), err)
	}
	shown := q.staysOut()
	if now := a.cameBack(); now != before {
		d.w.T.Errorf("%s did not open, and somebody came back to it all the same", a.name())
	}
	return shown
}

// Loads asks the app for a page, as a person inside notices whether they still are. For a tool behind a gate the request
// goes to the proxy, which asks the gate first. Somebody who is not inside any more is sent to sign in, with status 302.
func (i *Inside) Loads(ask ...func(*http.Request)) (status int, page string) {
	i.App.w.T.Helper()
	got, err := i.load(ask...)
	if err != nil {
		i.App.w.T.Fatalf("loading a page of %s: %v", i.App.name(), err)
	}
	return got.status, got.text
}

// load is Loads for any goroutine.
func (i *Inside) load(ask ...func(*http.Request)) (appPage, error) {
	b := i.Device.browser()
	r, err := b.asks(i.App.Server.URL+"/", nil, nil)
	if err != nil {
		return appPage{}, err
	}
	i.comes(r)
	for _, change := range ask {
		change(r)
	}
	return b.sends(b.bare, r)
}

// comes puts the cookie of this session on a request.
func (i *Inside) comes(r *http.Request) {
	name := appInside
	if i.App.gate.Load() != nil {
		name = appGateInside
	}
	r.AddCookie(appCookie(name, i.Token))
}

// Renewed renews the app's session with its refresh token, as an app does while its person works. It returns the code of
// RFC 6749 the renewal was refused with, or nothing. An app whose person is out puts them out itself.
func (i *Inside) Renewed() string {
	i.App.w.T.Helper()
	if i.Renews == "" {
		i.App.w.T.Fatalf("%s has no renewal token: an app that is told when a session ends gets none", i.App.name())
	}
	got, err := i.renews(i.Renews)
	switch {
	case err != nil:
		i.App.w.T.Fatalf("renewing a session of %s: %v", i.App.name(), err)
	case got.Error != "":
		i.App.site.drops(i.Session)
	default:
		i.Renews, i.access = got.Renews, got.Access
	}
	return got.Error
}

// Told returns what the service told the app about sessions that ended, each once, in the order it first heard of them.
// One that is no notice an app may believe fails the test, and so does one that came before.
func (a *App) Told() []Notice {
	a.w.T.Helper()
	a.w.Settle()
	var told []Notice
	seen := map[string]bool{}
	for _, r := range a.Server.Asked(appSignedOut) {
		notice, isOne, err := a.site.noticeIn(r.WithContext(a.w.T.Context())) // Its own ended with the call.
		switch {
		case !isOne: // It is the answer to a sign-out of its own.
		case err != nil:
			a.w.T.Errorf("%s was told of a sign-out and may not believe it: %v", a.name(), err)
		case seen[notice.id]:
			a.w.T.Errorf("%s was told of a sign-out with an id that came before", a.name())
		case !slices.Contains(told, notice.Notice):
			told = append(told, notice.Notice)
		}
		seen[notice.id] = true
	}
	return told
}

// Notice is one sign-out an app was told of.
type Notice struct {
	Session string
	User    string
}

// NonHuman is an account of software: a deploy pipeline, or an assistant somebody runs. It proves itself with a key
// and has no address.
type NonHuman struct {
	w  *World
	ID string
	// Company is the company that made it, and nil for one a person made in their own space.
	Company *Company
	Name    string
	keys    []*nonHumanKey
	Access  string
	Client
	Network string

	product *Product
	// enters is the company SignIn opens, and nil for its own space.
	enters *Company
}

// nonHumanKey is one key of a non-human identity.
type nonHumanKey struct {
	ID  string
	key *ecdsa.PrivateKey
}

// AddNonHuman makes a non-human identity that works in the company, with one key that lasts as long as the rule allows.
// An admin makes one of the company's own. Anybody else makes one they own and brings it in, where the rule lets them.
func (v *Visit) AddNonHuman(name string) *NonHuman {
	v.w.T.Helper()
	if role := v.Claims().TenantRole; role == identity.RoleAdmin || role == identity.RoleOwner {
		return v.Company.product.nonHuman(v.Client, v.Company, name)
	}
	n := v.Device.AddNonHuman(name)
	Do(v.w, v.AddNonHumanIdentityTenantMember, &pb.AddNonHumanIdentityTenantMemberRequest{
		TenantId: v.Company.ID, NonHumanIdentityId: n.ID,
	})
	n.enters = v.Company
	return n
}

// AddNonHuman makes a non-human identity a person owns. It is in no company yet. Its key takes a proof of the last
// minutes, which is less than the product's recent time.
func (d *Device) AddNonHuman(name string) *NonHuman {
	d.w.T.Helper()
	if passkey, has := newestKey[*Passkey](d.Person); has {
		d.Renew()
		d.Prove(passkey)
	} else {
		d.Recently()
	}
	return d.Person.product.nonHuman(d.Client, nil, name)
}

// SignIn proves the newest key and keeps the token. NonHuman.Try is for one that may be refused.
func (n *NonHuman) SignIn() identity.Claims {
	n.w.T.Helper()
	return n.SignInTo(n.enters)
}

// Try signs in and returns the refusal, or nil.
func (n *NonHuman) Try() *Refusal { return n.TryTo(n.enters) }

// tooOld says whether a refusal asks for nothing but a newer sign-in.
func tooOld(r *Refusal) bool { return r != nil && r.Reason == refusal.AppProofTooOld }
