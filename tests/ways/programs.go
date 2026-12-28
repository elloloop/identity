//go:build e2e || load

package ways

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// programAskPage is the page that puts the request of a program to the person.
const programAskPage = "/oauth/consent"

// ProgramKind is how a program makes itself known.
type ProgramKind int

const (
	// ByItsAddress has a document at an address of its own. ByItsAddressWithKeys also signs with a key it publishes.
	ByItsAddress ProgramKind = iota
	ByItsAddressWithKeys
	// ByRegistration registers itself the first time it meets the service.
	ByRegistration
	// AsAnApp is an app of the product, or of a company, that the owner let act for people.
	AsAnApp
)

// Program is a program that acts for people with the login they have, such as an assistant. It knows nothing but the
// address of a service, and finds everything else by the standards, as one does that nobody here wrote.
type Program struct {
	w       *World
	product *Product
	Name    string
	Kind    ProgramKind
	// ID is its client id. One that registers itself has none before it has met the service.
	ID string
	// Back is where answers go: an address of this computer, or of its own server.
	Back string
	// Server is where its document is, and where it takes answers when it is no program of somebody's computer. It is nil
	// for one that only registers itself.
	Server *Server
	App    *App
	// codesToo says that it takes answers at an address and asks with typed codes as well.
	codesToo bool

	key    *ecdsa.PrivateKey
	secret string
	// Network is where it calls from when it stands nowhere near its person. Empty: where its person is.
	Network string

	// meeting is held while it meets a service, so that it registers itself once.
	meeting sync.Mutex
	mu      sync.Mutex
	// knows is what it read of the product, and issuer the product whose id it has. One with an address has the same id
	// everywhere, and no issuer.
	knows  programKnows
	issuer string
	// near is the network of the person it was beside last, and posted every form it sent.
	near   string
	posted []url.Values
}

// programKnows is what a program read of the service at MetadataPath, in the words of RFC 8414.
type programKnows struct {
	Issuer     string   `json:"issuer"`
	Authorize  string   `json:"authorization_endpoint"`
	Token      string   `json:"token_endpoint"`
	Register   string   `json:"registration_endpoint"`
	Revoke     string   `json:"revocation_endpoint"`
	Device     string   `json:"device_authorization_endpoint"`
	Methods    []string `json:"token_endpoint_auth_methods_supported"`
	Challenges []string `json:"code_challenge_methods_supported"`
	Scopes     []string `json:"scopes_supported"`
	ByAddress  bool     `json:"client_id_metadata_document_supported"`
	SaysIssuer bool     `json:"authorization_response_iss_parameter_supported"`
}

// ProgramAsk is a request that waits for a person, in the browser of one device or for whoever types its code.
type ProgramAsk struct {
	Program *Program
	Service *ProgramService
	Device  *Device
	// RequestID is in the address of the page, and is empty for one that shows a code.
	RequestID string
	// Code is what the program shows, and poll what it asks again with.
	Code string

	poll, state, verifier string
	scopes                []string
	// page is where the person types the code. every is how long the program waits between two questions, and lasts how
	// long the code is good.
	page         string
	every, lasts Span
}

// Connected is a program that somebody let act for them at one service.
type Connected struct {
	Program *Program
	Service *ProgramService
	Device  *Device
	Scopes  []string
	Lasts   int
	Access  string
	Refresh string
}

// programSettings are those of a product that takes programs, with everything else as a new product has it.
func programSettings(more ...Setting) []Setting {
	return append([]Setting{{"ways.programs.on", true}}, more...)
}

// NewProgram makes a program that nobody here has heard of yet. An app is registered by the product's owner, for each
// of the services it may act at.
func (p *Product) NewProgram(name string, kind ProgramKind, at ...*ProgramService) *Program {
	p.w.T.Helper()
	g := &Program{w: p.w, product: p, Name: name, Kind: kind, near: p.w.newNetwork()}
	switch kind {
	case AsAnApp:
		g.App = p.AddApp(name, pb.AppKind_APP_KIND_OIDC, func(s *pb.OIDCClientSettings) {
			for _, service := range at {
				s.ActsAt = append(s.ActsAt, &pb.ProgramReach{Resource: service.Server.URL})
			}
		})
		g.actsAs(g.App)
	case ByItsAddress, ByItsAddressWithKeys:
		if kind == ByItsAddressWithKeys {
			g.key = p.w.newProgramKey()
		}
		g.Server = programServer(g)
		g.ID, g.Back = g.Server.URL+programDocumentPath, p.w.programBack()
	default:
		g.Back = p.w.programBack()
	}
	return g
}

// actsAs has the program be an app that is registered already.
func (g *Program) actsAs(a *App) {
	g.App, g.Server = a, a.Server
	g.ID, g.secret, g.issuer = a.Client.GetClientId(), a.Secret, "https://"+g.product.Host
	g.Back = a.Server.URL + appBack
}

// newProgramKey makes a key that a program signs with.
func (w *World) newProgramKey() *ecdsa.PrivateKey {
	w.T.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.T.Fatalf("making the key of a program: %v", err)
	}
	return key
}

// programBack is an address on the computer that a person sits at, where a program waits for its answer. No other
// program has its port while the journey goes on.
func (w *World) programBack() string {
	w.T.Helper()
	listener, err := listenOn(w.T.Context(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		w.T.Fatalf("opening a port for a program: %v", err)
	}
	w.T.Cleanup(func() { _ = listener.Close() })
	return "http://" + listener.Addr().String() + appBack
}

// programOpening is held while a program looks for a host that nobody has yet, and takes it.
var programOpening sync.Mutex

// programServer puts the server of a program up. Two programs may have one name, as anybody may take any, and each still
// has a host of its own.
func programServer(g *Program) *Server {
	g.w.T.Helper()
	programOpening.Lock()
	defer programOpening.Unlock()
	const longest = 40 // A name may be longer than the part of a host can be.
	slug := cmp.Or(appSlug(g.Name), "program")
	slug = strings.Trim(slug[:min(len(slug), longest)], "-")
	host := slug + ".example"
	for n := 2; g.w.Outside.has(host); n++ {
		host = slug + "-" + strconv.Itoa(n) + ".example"
	}
	return g.w.Outside.Serve(host, programSite{g})
}

// has says whether a server is there under a name, or was.
func (o *Outside) has(name string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, there := o.hosts[name]
	return there
}

// ShowsCodes makes the program one with no browser, which says so in its document or as it registers.
func (g *Program) ShowsCodes() *Program {
	g.w.T.Helper()
	g.Back = ""
	return g
}

// AlsoShowsCodes has a program ask through a browser, and with a code that a person types too.
func (g *Program) AlsoShowsCodes() *Program {
	g.w.T.Helper()
	g.codesToo = true
	return g
}

// Asks sends the browser of a device to the service with a request for scopes, and stops at the page that puts it to
// the person. A program that was sent away by a service with 401 or 403 does this.
func (g *Program) Asks(d *Device, s *ProgramService, scopes ...string) *ProgramAsk {
	g.w.T.Helper()
	if err := g.meetsBeside(d, s); err != nil {
		g.w.T.Fatalf("%s cannot ask to act at %s: %v", g.Name, s.Server.Name, err)
	}
	k, address := g.wants(d, s, scopes, nil)
	page, back, err := k.opens(address)
	switch {
	case err != nil:
		g.w.T.Fatalf("%s sent a browser to ask, which did not arrive: %v", g.Name, err)
	case back != "":
		g.w.T.Fatalf("%s sent a browser to ask, and nobody was asked: %s", g.Name, programTold(back))
	case k.RequestID == "":
		g.w.T.Fatalf("%s sent a browser to ask, and it is not at the page for programs, but at %s", g.Name, page.says())
	}
	return k
}

// meetsBeside is meets from the network of the person that the program is beside from now on.
func (g *Program) meetsBeside(d *Device, s *ProgramService) error {
	g.w.T.Helper()
	g.mu.Lock()
	g.near = d.Network
	g.mu.Unlock()
	return g.meets(g.w.T.Context(), s)
}

// wants is a new request and the address that a browser is sent to with it. changed sees what is in that address.
func (g *Program) wants(d *Device, s *ProgramService, scopes []string, changed func(url.Values)) (k *ProgramAsk, address string) {
	k = &ProgramAsk{Program: g, Service: s, Device: d, verifier: randomHex(32), scopes: scopes}
	g.w.secret("what a request of "+g.Name+" is proved with", k.verifier)
	challenge := sha256.Sum256([]byte(k.verifier))
	asks := url.Values{
		"response_type": {"code"}, "client_id": {g.id()}, "redirect_uri": {g.Back}, "resource": {s.Server.URL},
		"state": {randomHex(16)}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
	if len(scopes) > 0 {
		asks.Set("scope", strings.Join(scopes, " "))
	}
	if changed != nil {
		changed(asks)
	}
	k.state = asks.Get("state")
	return k, g.known().Authorize + "?" + asks.Encode()
}

// opens has the browser of the device go to an address, and on as it is sent, until it is at the page for programs, at
// one that sends nobody on, or on its way to a program. back is that way.
func (k *ProgramAsk) opens(address string) (page appPage, back string, err error) {
	b := k.Device.browser()
	r, err := b.asks(address, nil, nil)
	if err != nil {
		return appPage{}, "", err
	}
	for range appHops {
		if !b.ofTheService(r.URL.Host) {
			return page, r.URL.String(), nil
		}
		if page, err = b.sends(b.client, r); err != nil {
			return appPage{}, "", err
		}
		next, on, err := b.next(page)
		if err != nil {
			return appPage{}, "", err
		}
		if !on {
			if page.status == http.StatusOK && page.at.Path == programAskPage {
				k.RequestID = page.at.Query().Get("request_id")
			}
			return page, "", nil
		}
		r = next
	}
	return appPage{}, "", fmt.Errorf("a browser was sent on %d times and arrived nowhere, last at %s", appHops, r.URL.Host)
}

// programTold is an answer to a program as a failure prints it: where it went and what is wrong, and no code.
func programTold(address string) string {
	at, err := url.Parse(address)
	if err != nil {
		return "it was sent to a text that is no address"
	}
	return fmt.Sprintf("%s was told %q: %s", at.Host, at.Query().Get("error"), at.Query().Get("error_description"))
}

// AsksAndIsTold is Asks for a request the service does not take. It returns what came back: at the program, when the
// browser was sent there, and else the page the person reads.
//
// A product that takes no such program, or no program any more, is asked all the same, as not every program reads what a
// product takes.
func (g *Program) AsksAndIsTold(d *Device, s *ProgramService, changed func(url.Values)) (back url.Values, page appPage) {
	g.w.T.Helper()
	if err := g.meetsBeside(d, s); err != nil && g.known().Authorize == "" {
		g.w.T.Fatalf("%s cannot ask to act at %s: %v", g.Name, s.Server.Name, err)
	}
	k, address := g.wants(d, s, nil, changed)
	page, to, err := k.opens(address)
	switch {
	case err != nil:
		g.w.T.Fatalf("%s sent a browser to ask, which did not arrive: %v", g.Name, err)
	case k.RequestID != "":
		g.w.T.Errorf("a request of %s was put to the person, and must not be", g.Name)
		return nil, page
	case to == "":
		return nil, page
	}
	if _, refused, err := k.arrives(to); err != nil || refused == "" {
		g.w.T.Errorf("%s does not believe the answer it got, %s: %v", g.Name, programTold(to), err)
	}
	at, err := url.Parse(to)
	if err != nil {
		g.w.T.Fatalf("%s was answered at a text that is no address", g.Name)
	}
	return at.Query(), appPage{}
}

// AsksWithACode gets a code to show, for a person who types it in the browser of a device.
func (g *Program) AsksWithACode(d *Device, s *ProgramService, scopes ...string) *ProgramAsk {
	g.w.T.Helper()
	if err := g.meetsBeside(d, s); err != nil {
		g.w.T.Fatalf("%s cannot ask to act at %s: %v", g.Name, s.Server.Name, err)
	}
	if g.known().Device == "" {
		g.w.T.Fatalf("%s has no browser, and the product gives no codes to type", g.Name)
	}
	form := url.Values{"resource": {s.Server.URL}}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	said, refused := g.submits(g.w.T.Context(), d, g.known().Device, form)
	if refused != nil {
		g.w.T.Fatalf("%s asked for a code and got none: %s", g.Name, refused)
	}
	k := &ProgramAsk{Program: g, Service: s, Device: d, scopes: scopes}
	if err := k.shows(said.text); err != nil {
		g.w.T.Fatalf("%s cannot show the code it got: %v", g.Name, err)
	}
	return k
}

// programWaits is how long a program waits between two questions where it is not told (RFC 8628, 3.2).
const programWaits = 5

// shows reads the codes that a program with no browser got.
func (k *ProgramAsk) shows(text []byte) error {
	var got struct {
		Poll  string `json:"device_code"`
		Code  string `json:"user_code"`
		Page  string `json:"verification_uri"`
		Whole string `json:"verification_uri_complete"`
		Lasts int    `json:"expires_in"`
		Every int    `json:"interval"`
	}
	if err := json.Unmarshal(text, &got); err != nil {
		return fmt.Errorf("read the codes: %w", err)
	}
	switch {
	case got.Poll == "" || got.Code == "" || got.Page == "" || got.Lasts <= 0:
		return errors.New("a code, where to type it or how long it is good is missing")
	case got.Whole != "" || strings.Contains(got.Page, got.Code):
		return errors.New("there is an address with the code in it, which somebody would open who sees no program")
	}
	k.Program.w.secret("the code that "+k.Program.Name+" shows", got.Code)
	k.Program.w.secret("the code that "+k.Program.Name+" asks again with", got.Poll)
	k.Code, k.poll, k.page = got.Code, got.Poll, got.Page
	k.every, k.lasts = Span(cmp.Or(got.Every, programWaits))*time.Second, Span(got.Lasts)*time.Second
	return nil
}

// Sees is what the page shows the person of the request.
//
// Somebody whose account has no name yet gives it one, as no program acts for anybody nameless.
func (k *ProgramAsk) Sees() *pb.GetAskingProgramResponse {
	k.Program.w.T.Helper()
	programNames(k.Device)
	return Do(k.Program.w, k.Device.GetAskingProgram, k.asked())
}

// programNames gives the account of a device a name where it has none: the first part of an address of its person's. A
// session that may not do that leaves the account as it is.
func programNames(d *Device) {
	d.w.T.Helper()
	me, refused := Try(d.w, d.GetCurrentUser, &pb.GetCurrentUserRequest{})
	if refused != nil || me.GetUser().GetName() != "" || len(d.Person.Names) == 0 {
		return
	}
	name, _, _ := strings.Cut(d.Person.Names[0], "@")
	if _, refused := Try(d.w, d.UpdateProfile, &pb.UpdateProfileRequest{Name: strings.ToUpper(name[:1]) + name[1:]}); refused != nil {
		d.w.T.Logf("%s could not be given a name: %s", name, refused.Says)
	}
}

// asked names the request as the page does.
func (k *ProgramAsk) asked() *pb.GetAskingProgramRequest {
	if k.Code != "" {
		return &pb.GetAskingProgramRequest{Asked: &pb.GetAskingProgramRequest_Code{Code: k.Code}}
	}
	return &pb.GetAskingProgramRequest{Asked: &pb.GetAskingProgramRequest_RequestId{RequestId: k.RequestID}}
}

// Answering changes what a person says yes to, such as where or as whom.
type Answering func(*pb.AnswerProgramRequest)

// InCompany says yes for a company, and not for one's own space.
func InCompany(c *Company) Answering {
	return func(r *pb.AnswerProgramRequest) { r.TenantId = c.ID }
}

// AsNonHuman says yes for a non-human identity of one's own.
func AsNonHuman(n *NonHuman) Answering {
	return func(r *pb.AnswerProgramRequest) { r.ActsAsUserId = n.ID }
}

// Yes lets the program in, and has it trade what it is given.
func (k *ProgramAsk) Yes(answering ...Answering) *Connected {
	g := k.Program
	g.w.T.Helper()
	says := k.said(true, answering...)
	c := k.goesOn(Do(g.w, k.Device.AnswerProgram, says).GetRedirectUri())
	if !sameScopes(c.Scopes, says.GetScopes()) {
		g.w.T.Errorf("%s was given %v, where the person said yes to %v", g.Name, c.Scopes, says.GetScopes())
	}
	return c
}

// sameScopes says whether two lists have the same scopes, in any order.
func sameScopes(one, other []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(one)), slices.Sorted(slices.Values(other)))
}

// goesOn is what the program does once its person said yes: it takes the code that their browser brings to the address,
// or, where they typed one, asks for the answer.
func (k *ProgramAsk) goesOn(address string) *Connected {
	g := k.Program
	g.w.T.Helper()
	if k.Code != "" {
		c, refused := k.asksAgain(address)
		if refused != nil {
			g.w.T.Fatalf("%s was let in by a code, and gets nothing: %s", g.Name, refused)
		}
		return c
	}
	code, refused, err := k.arrives(address)
	if err != nil {
		g.w.T.Fatalf("%s does not believe the answer it got: %v", g.Name, err)
	}
	if refused != "" {
		g.w.T.Fatalf("%s was let in, and is told %q", g.Name, refused)
	}
	c, not := k.trades(g.w.T.Context(), code)
	if not != nil {
		g.w.T.Fatalf("%s was let in, and gets nothing for its code: %s", g.Name, not)
	}
	return c
}

// asksAgain is the program's next question after somebody answered to its code, as soon as it may ask one. Their browser
// goes nowhere then.
func (k *ProgramAsk) asksAgain(address string) (*Connected, *programRefused) {
	g := k.Program
	g.w.T.Helper()
	if address != "" {
		g.w.T.Errorf("a browser is sent on to %s, which has none: %s", g.Name, programTold(address))
	}
	g.w.Clock.Pass(k.every)
	return k.polls(g.w.T.Context())
}

// No refuses the program, and returns what it was told.
func (k *ProgramAsk) No() string {
	g := k.Program
	g.w.T.Helper()
	address := Do(g.w, k.Device.AnswerProgram, k.said(false)).GetRedirectUri()
	if k.Code != "" {
		_, refused := k.asksAgain(address)
		if refused == nil {
			g.w.T.Fatalf("%s was refused, and was given tokens", g.Name)
		}
		return refused.Word
	}
	_, refused, err := k.arrives(address)
	if err != nil {
		g.w.T.Fatalf("%s does not believe the answer it got: %v", g.Name, err)
	}
	if refused == "" {
		g.w.T.Errorf("%s was refused, and was given a code", g.Name)
	}
	return refused
}

// said is what a person says: yes to all that was asked for, in their own space, unless answering changes it. A place
// that lets a program have less offers no more than that on its page, so whoever leaves the scopes alone says yes to
// what is there.
func (k *ProgramAsk) said(yes bool, answering ...Answering) *pb.AnswerProgramRequest {
	k.Program.w.T.Helper()
	sees := k.Sees()
	says := &pb.AnswerProgramRequest{RequestId: sees.GetRequestId(), ExpectedRevision: sees.GetRevision(), Yes: yes}
	if !yes {
		return says
	}
	for _, scope := range sees.GetService().GetScopes() {
		says.Scopes = append(says.Scopes, scope.GetScope())
	}
	all := slices.Clone(says.GetScopes())
	for _, change := range answering {
		change(says)
	}
	if place := programPlace(sees, says.GetTenantId()); len(place.GetScopes()) > 0 && slices.Equal(says.GetScopes(), all) {
		says.Scopes = slices.Clone(place.GetScopes())
	}
	return says
}

// programPlace is one of the places on the page: a company by its id, and one's own space for none. It is nil where the
// page does not have it.
func programPlace(sees *pb.GetAskingProgramResponse, tenantID string) *pb.ProgramPlace {
	at := slices.IndexFunc(sees.GetPlaces(), func(p *pb.ProgramPlace) bool { return p.GetTenant().GetTenantId() == tenantID })
	if at < 0 {
		return nil
	}
	return sees.GetPlaces()[at]
}

// Calls has the program use the service for something that needs one scope, and returns the status. It renews nothing.
func (c *Connected) Calls(scope string) int {
	c.Program.w.T.Helper()
	said, err := c.calls(scope)
	switch {
	case err != nil:
		c.Program.w.T.Errorf("%s could not use the service: %v", c.Program.Name, err)
	case said.status == http.StatusInternalServerError:
		c.Program.w.T.Errorf("%s could not use the service, which says: %s", c.Program.Name, said.text)
	}
	return said.status
}

// calls is Calls with all that the service answered.
func (c *Connected) calls(scope string) (programAnswer, error) {
	r, err := http.NewRequestWithContext(c.Program.w.T.Context(), http.MethodGet, c.Service.Server.URL+"/"+url.PathEscape(scope), http.NoBody)
	if err != nil {
		return programAnswer{}, fmt.Errorf("ask a service: %w", withoutAddress(err))
	}
	r.Header.Set("Authorization", "Bearer "+c.Access)
	return c.Program.sends(r, c.Device)
}

// Renews has the program go on, and returns what the service says where it may not.
func (c *Connected) Renews(scopes ...string) (refused string) {
	g := c.Program
	g.w.T.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {c.Refresh}, "resource": {c.Service.Server.URL}}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	knows, err := g.knowing(g.w.T.Context(), c.Service)
	if err != nil {
		g.w.T.Fatalf("%s does not find where to renew: %v", g.Name, err)
	}
	got, not := g.posts(g.w.T.Context(), c.Device, knows.Token, form)
	if not != nil {
		return cmp.Or(not.Word, not.String())
	}
	if lacks := got.lacks(); lacks != "" {
		g.w.T.Errorf("%s went on, and got %s", g.Name, lacks)
	}
	if got.Refresh == c.Refresh || got.Access == c.Access {
		g.w.T.Errorf("%s went on, and was given a token that it had before", g.Name)
	}
	c.Access, c.Refresh, c.Lasts, c.Scopes = got.Access, got.Refresh, got.Lasts, strings.Fields(got.Scope)
	return ""
}

// Copy is the program on another computer, or in another process, that has the same tokens and hears of none of the
// other's.
func (c *Connected) Copy() *Connected {
	other := *c
	return &other
}

// Leaves has the program say that it is done (RFC 7009).
func (c *Connected) Leaves() {
	g := c.Program
	g.w.T.Helper()
	knows, err := g.knowing(g.w.T.Context(), c.Service)
	if err != nil {
		g.w.T.Fatalf("%s does not find where to say that it is done: %v", g.Name, err)
	}
	if _, refused := g.posts(g.w.T.Context(), c.Device, knows.Revoke, url.Values{"token": {cmp.Or(c.Refresh, c.Access)}}); refused != nil {
		g.w.T.Errorf("%s said that it is done, and was answered: %s", g.Name, refused)
	}
}
