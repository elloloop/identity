//go:build e2e || load

package ways

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

// signedInPath is the page of an app that people come back to when they signed in somewhere else.
const signedInPath = "/signed-in"

// Provider is a sign-in outside the service that many people have an account at, such as Google. Its server stands in
// Outside and follows OpenID Connect, or does what the real one does instead.
type Provider struct {
	w *World
	// Name is what the contract calls it: "google", "microsoft", "apple", "github" or "x".
	Name     string
	Server   *Server
	ClientID string
	// Secret is what the provider takes from the service as proof that it is the client. For Apple it is the private key
	// that signs such a proof. A provider whose Secret is changed no longer takes the service for its client.
	Secret string
	openid *openid
}

// Account is one account at a provider or at a company's sign-in, and what its server says of it. A journey changes
// the fields to make the server say something else.
type Account struct {
	at      issuer
	Subject string
	Address string
	// Verified is whether the server says the address was checked. A SAML server says nothing of it.
	Verified bool
	// Claims are added to its token as they are, over what the server would say, or to what GitHub and X tell of the
	// account. One that is nil takes a claim out.
	//
	// A SAML server has the same names for the parts of its assertion: iss, aud, sub, iat, exp, recipient and
	// in_response_to. Every other claim is an attribute, such as email, and one with several values is a []string.
	Claims map[string]any
	// Strong is whether the server says the person used a second factor.
	Strong bool
	// Key, when it is set, is what a SAML server signs with in place of the one it publishes.
	Key *CertifiedKey
	// Fake, when it is set, changes the answer on its way back: an attacker's hand on it. The answer is what the page
	// sends the browser back with: code and state, or SAMLResponse and RelayState. It is called when the page has
	// answered and the service knows of nothing yet.
	Fake func(answer url.Values)
}

// issuer is a server that signs people in and sends the browser back: a Provider or a CompanySignIn.
type issuer interface {
	way() pb.Way
	start(r *pb.StartProofRequest)
	answer(a *Account, page string) *pb.RedirectAnswer
}

// Provider sets up one of the providers for the product, with a server of its own and a client of the product's there.
// Asked for again, it is the same one.
func (w *World) Provider(name string) *Provider {
	w.T.Helper()
	p := w.provides(name)
	client := &pb.ProjectOAuthProviderConfig{Provider: name, Source: "project", ClientId: p.ClientID}
	if name == providerApple {
		client.AppleTeamId, client.AppleKeyId, client.ApplePrivateKey = appleTeam, appleKeyID, p.Secret
	} else {
		client.ClientSecret = p.Secret
	}
	Do(w, w.Staffed().AdminSetProjectOAuthProvider, &pb.AdminSetProjectOAuthProviderRequest{
		ProjectId: w.Product.ID, Config: client,
	})
	return p
}

// provides is a provider whose server is open. No product has its client yet.
func (w *World) provides(name string) *Provider {
	w.T.Helper()
	if !slices.Contains(providerNames, name) {
		w.T.Fatalf("there is no provider %q: there are %s", name, strings.Join(providerNames, ", "))
	}
	h := w.hosting()
	h.provided.Lock()
	defer h.provided.Unlock()
	if p, there := h.providers[name]; there {
		return p
	}
	p := &Provider{w: w, Name: name, ClientID: "client-at-" + name}
	if name == providerApple {
		p.Secret = w.appleKey()
	} else {
		p.Secret = rand.Text()
	}
	w.secret("the secret of the client at "+name, p.Secret)
	p.openid = newOpenID(w, name, func() (id, secret string) { return p.ClientID, p.Secret }, w.returnsTo)
	p.openid.opens(providerHost(name), p.openid.calls())
	p.Server = p.openid.server
	if h.providers == nil {
		h.providers = map[string]*Provider{}
	}
	h.providers[name] = p
	return p
}

// appleKey is a private key as Apple hands one out.
func (w *World) appleKey() string {
	w.T.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		w.T.Fatalf("making a key for Apple: %v", err)
	}
	written, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		w.T.Fatalf("writing a key for Apple: %v", err)
	}
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: written}))
	// A log writes the ends of lines another way, so a line that no other key has is looked for by itself. The first one
	// after the heading begins as that of every key does.
	w.secret("a line of the key for Apple", strings.Split(text, "\n")[2])
	return text
}

// returnsTo says whether an address is one people may be sent back to: a page of a product's app, or of its sign-in.
func (w *World) returnsTo(address string) bool {
	if strings.ContainsAny(address, "?#") {
		return false
	}
	return slices.ContainsFunc(append(w.hosting().all(), w.Product), func(p *Product) bool {
		return p != nil &&
			(strings.HasPrefix(address, "https://app."+site(p.Name)+"/") || strings.HasPrefix(address, "https://"+p.Host+"/"))
	})
}

// Account is an account at the provider with this address.
func (p *Provider) Account(address string) *Account {
	return &Account{at: p, Subject: p.Name + "-" + address, Address: address, Verified: true}
}

// Rotates makes the provider sign with a new key, as they all do now and then. The old one is no longer published.
func (p *Provider) Rotates() {
	p.w.T.Helper()
	p.openid.rotates()
}

func (p *Provider) way() pb.Way { return pb.Way_WAY_PROVIDER }

func (p *Provider) start(r *pb.StartProofRequest) {
	r.Way, r.Provider = p.way(), p.Name
	r.RedirectUri = p.w.appOf(r.GetProduct()) + signedInPath
}

// answer plays the browser at the provider's page: signed in as the account, allowed, and sent back to the app.
func (p *Provider) answer(a *Account, page string) *pb.RedirectAnswer {
	p.w.T.Helper()
	_, sent := p.openid.visit(a, page)
	if a.Fake != nil {
		a.Fake(sent)
	}
	return &pb.RedirectAnswer{Code: sent.Get("code"), State: sent.Get("state"), AppleUserJson: sent.Get("user")}
}

// Way is a provider or a company's sign-in.
func (a *Account) Way() pb.Way { return a.at.way() }

// Start presses the button.
func (a *Account) Start(r *pb.StartProofRequest) { a.at.start(r) }

// Answer goes to the page and comes back. Asked again, it goes there again, as somebody does who opens the page once
// more: what it comes back with is new.
func (a *Account) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	w.T.Helper()
	page := asked.GetRedirectUrl()
	if page == "" {
		w.T.Fatalf("somebody signs in with an account elsewhere, and the service named no page to go to: it answered %T", asked.GetAsk())
	}
	r.Answer = &pb.FinishProofRequest_Redirect{Redirect: a.at.answer(a, page)}
}

// CompanySignIn is a company's own sign-in: a server the company runs, which says who its people are.
type CompanySignIn struct {
	w       *World
	Company *Company
	Server  *Server
	// SAML is whether it speaks SAML, and OpenID Connect otherwise.
	SAML bool
	// Connection is how the service knows it, as the company's admin set it up. The server takes the service's requests
	// for this one alone: it sends people back to the address the connection names.
	Connection *pb.SignInConnection
	// ClientID and Secret are what the service proves to an OpenID Connect server that it is its client with. SAML has
	// neither.
	ClientID string
	Secret   string
	host     string
	openid   *openid
	saml     *samlServer
}

// OwnSignIn opens a sign-in of a company's own at "idp.<its domain>", and connects it: set up as a draft, and tried by
// the admin with their own account there, which turns it on. A company's second one is at "idp2.<its domain>".
func (v *Visit) OwnSignIn(saml bool) *CompanySignIn {
	v.w.T.Helper()
	s := v.Company.signIn(saml)
	s.drafts(v)
	s.tries(v)
	return s
}

// signIn is a sign-in of the company's own whose server is open, and which the service knows nothing of yet.
func (c *Company) signIn(saml bool) *CompanySignIn {
	c.w.T.Helper()
	if len(c.Domains) == 0 {
		c.w.T.Fatalf("%s has no domain, so there is nobody its own sign-in could speak for", c.Name)
	}
	s := &CompanySignIn{w: c.w, Company: c, SAML: saml, host: "idp." + c.Domains[0]}
	for n := 2; s.stands(); n++ {
		s.host = fmt.Sprintf("idp%d.%s", n, c.Domains[0])
	}
	if saml {
		s.serveSAML()
	} else {
		s.serveOIDC()
	}
	return s
}

// stands says whether there is a server under the name of this one already.
func (s *CompanySignIn) stands() bool {
	_, err := s.w.Outside.LookupNetIP(s.w.T.Context(), "ip", s.host)
	return err == nil
}

// drafts sets the sign-in up at the service for the company's first domain, as its admin does. Nobody comes in by it
// yet.
func (s *CompanySignIn) drafts(v *Visit) {
	c := s.Company
	s.w.T.Helper()
	v.Device.Recently()
	domains := Do(s.w, v.ListTenantDomains, &pb.ListTenantDomainsRequest{TenantId: c.ID}).GetDomains()
	first := slices.IndexFunc(domains, func(d *pb.Domain) bool { return d.GetDomain() == c.Domains[0] })
	if first < 0 {
		s.w.T.Fatalf("%s says it has the domain %s, and the service does not list it", c.Name, c.Domains[0])
	}
	draft := &pb.SignInConnection{
		TenantId: c.ID, Name: c.Name + " sign-in", DomainId: domains[first].GetId(),
		State: pb.ConnectionState_CONNECTION_STATE_DRAFT,
	}
	if s.SAML {
		draft.Provider = &pb.SignInConnection_Saml{Saml: &pb.SamlConnection{MetadataUrl: s.Server.URL + metadataPath}}
	} else {
		draft.Provider = &pb.SignInConnection_Oidc{Oidc: &pb.OidcConnection{Issuer: s.Server.URL, ClientId: s.ClientID}}
	}
	s.Connection = Do(s.w, v.SetSignInConnection, &pb.SetSignInConnectionRequest{
		TenantId: c.ID, Connection: draft, ClientSecret: s.Secret,
	}).GetConnection()
}

// MakesAccounts has the sign-in make an account for whoever the company knows and the service does not. What it says anew
// is a draft, so it is tried once more.
func (s *CompanySignIn) MakesAccounts(v *Visit) {
	s.w.T.Helper()
	s.Connection = Do(s.w, v.SetSignInConnection, &pb.SetSignInConnectionRequest{
		TenantId: s.Company.ID, ExpectedVersion: s.Connection.GetVersion(),
		Connection: &pb.SignInConnection{
			Id: s.Connection.GetId(), TenantId: s.Company.ID, Name: s.Connection.GetName(), DomainId: s.Connection.GetDomainId(),
			State: pb.ConnectionState_CONNECTION_STATE_DRAFT, MakesAccounts: true,
			Provider: &pb.SignInConnection_Oidc{Oidc: &pb.OidcConnection{Issuer: s.Server.URL, ClientId: s.ClientID}},
		},
	}).GetConnection()
	s.tries(v)
}

// tries signs the admin in through the draft with their own account at the company, which turns it on.
func (s *CompanySignIn) tries(v *Visit) {
	s.w.T.Helper()
	own := slices.IndexFunc(v.Device.Person.Names, func(name string) bool {
		_, domain, _ := strings.Cut(name, "@")
		return strings.EqualFold(domain, s.Company.Domains[0])
	})
	if own < 0 {
		s.w.T.Fatalf("whoever tries the sign-in of %s needs an address at %s of their own", s.Company.Name, s.Company.Domains[0])
	}
	account := s.Account(v.Device.Person.Names[own])
	account.Strong = true // It turns on what only an admin may, and that takes two steps.
	v.Device.Prove(account)

	lasting := cmp.Or(s.Connection.GetReplacesConnectionId(), s.Connection.GetId())
	all := Do(s.w, v.ListSignInConnections, &pb.ListSignInConnectionsRequest{TenantId: s.Company.ID}).GetConnections()
	on := slices.IndexFunc(all, func(c *pb.SignInConnection) bool {
		return c.GetId() == lasting && c.GetState() == pb.ConnectionState_CONNECTION_STATE_ON
	})
	if on < 0 {
		s.w.T.Fatalf("the sign-in of %s was tried by who made it, and is not on", s.Company.Name)
	}
	s.Connection = all[on]
}

// serveOIDC answers as a company's OpenID Connect server.
func (s *CompanySignIn) serveOIDC() {
	s.w.T.Helper()
	s.ClientID, s.Secret = "client-at-"+s.host, rand.Text()
	s.w.secret("the secret of the client at "+s.host, s.Secret)
	s.openid = newOpenID(s.w, "",
		func() (id, secret string) { return s.ClientID, s.Secret },
		func(address string) bool { return address != "" && address == s.Connection.GetRedirectUri() })
	s.openid.opens(s.host, s.openid.calls())
	s.Server = s.openid.server
}

// serveSAML answers as a company's SAML server.
func (s *CompanySignIn) serveSAML() {
	s.w.T.Helper()
	s.saml = newSAMLServer(s.w, s.w.CertifiedKey(s.host, time.Time{}), func() (entityID, returnTo string) {
		return s.Connection.GetEntityId(), s.Connection.GetRedirectUri()
	})
	s.saml.opens(s.host, s.saml.calls())
	s.Server = s.saml.server
}

// Account is an account at the company's sign-in with this address.
func (s *CompanySignIn) Account(address string) *Account {
	return &Account{at: s, Subject: "u-" + address, Address: address, Verified: true}
}

// Rotates makes the company's server sign with a new key and publish that one alone. The service finds a new key of an
// OpenID Connect server when it meets one. The metadata of a SAML server it reads again now and then, and until it has,
// what the new key signs is refused.
func (s *CompanySignIn) Rotates() {
	s.w.T.Helper()
	if s.SAML {
		s.SignsWith(s.w.CertifiedKey(s.host, time.Time{}))
		return
	}
	s.openid.rotates()
}

// SignsWith makes a SAML server publish these keys alone and sign with the first.
func (s *CompanySignIn) SignsWith(keys ...CertifiedKey) {
	s.w.T.Helper()
	if !s.SAML || len(keys) == 0 {
		s.w.T.Fatal("a certificate is what a SAML server signs with, and it needs one")
	}
	s.saml.signsWith(keys)
}

// Metadata is what a SAML server says of itself, for an admin who pastes it in place of naming where it is.
func (s *CompanySignIn) Metadata() string {
	s.w.T.Helper()
	if !s.SAML {
		s.w.T.Fatal("an OpenID Connect server has no metadata to paste")
	}
	return s.saml.metadata()
}

func (s *CompanySignIn) way() pb.Way { return pb.Way_WAY_COMPANY }

func (s *CompanySignIn) start(r *pb.StartProofRequest) {
	r.Way, r.ConnectionId, r.TenantId = s.way(), s.Connection.GetId(), s.Company.ID
	r.RedirectUri = s.w.appOf(r.GetProduct()) + signedInPath
}

// answer plays the browser at the company's page, and then at the service's own, which hands what came to the app. An
// answer that somebody has a hand on is given to the app as they made it.
func (s *CompanySignIn) answer(a *Account, page string) *pb.RedirectAnswer {
	s.w.T.Helper()
	login := s.page()
	to, sent := login.visit(a, page)
	if a.Fake != nil {
		a.Fake(sent)
	} else {
		sent = s.handedOn(to, sent)
	}
	return &pb.RedirectAnswer{
		Code: sent.Get("code"), State: cmp.Or(sent.Get("state"), sent.Get("RelayState")),
		SamlResponse: cmp.Or(sent.Get("saml_response"), sent.Get("SAMLResponse")),
	}
}

// page is where the company's people sign in.
func (s *CompanySignIn) page() *loginPage {
	if s.SAML {
		return s.saml.loginPage
	}
	return s.openid.loginPage
}

// handedOn takes the browser to the service's page with what the company's sent it back with, and returns what that
// page gives the app.
func (s *CompanySignIn) handedOn(to string, sent url.Values) url.Values {
	t := s.w.T
	t.Helper()
	method, body := http.MethodGet, io.Reader(http.NoBody)
	if s.SAML {
		method, body = http.MethodPost, strings.NewReader(sent.Encode())
	} else {
		to += "?" + sent.Encode()
	}
	r, err := http.NewRequestWithContext(t.Context(), method, to, body)
	if err != nil {
		t.Fatalf("%s sends people back to what is no address: %v", s.host, withoutAddress(err))
	}
	if s.SAML {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	browser := &http.Client{Transport: s.w.transport(nil), Timeout: answersWithin, CheckRedirect: staysThere}
	res, err := browser.Do(r)
	if err != nil {
		t.Fatalf("the page that takes what %s sends does not answer: %v", s.host, withoutAddress(err))
	}
	defer func() { _ = res.Body.Close() }()
	var on url.Values
	if s.SAML && res.StatusCode == http.StatusOK {
		on, err = linkedOn(res.Body)
	} else {
		_, on, err = sentOn(res)
	}
	if err != nil {
		t.Fatalf("the page that takes what %s sends gives the app nothing: %v", s.host, err)
	}
	return on
}

// linkedOn reads what the link of a page carries behind its #, which no server is sent.
func linkedOn(page io.Reader) (url.Values, error) {
	top, err := html.Parse(page)
	if err != nil {
		return nil, fmt.Errorf("reading the page: %w", err)
	}
	for n := range top.Descendants() {
		if n.DataAtom != atom.A {
			continue
		}
		_, behind, _ := strings.Cut(valueOf(n, "href"), "#")
		carried, err := url.ParseQuery(behind)
		if err != nil || len(carried) == 0 {
			return nil, errors.New("its link carries nothing that can be read")
		}
		return carried, nil
	}
	return nil, errors.New("it has no link")
}

// Unsolicited is a SAML answer nobody asked for, as one that starts at the company's own page or in an attacker's
// hand. Its relay state is the address of the app, unless the account's Fake makes it another.
func (s *CompanySignIn) Unsolicited(a *Account) *pb.RedirectAnswer {
	s.w.T.Helper()
	if !s.SAML {
		s.w.T.Fatal("only a SAML server sends an answer that nobody asked for")
	}
	entityID, returnTo := s.saml.takes()
	response, err := s.saml.response(*a, samlRequest{Issuer: entityID, ReturnTo: returnTo})
	if err != nil {
		s.w.T.Fatalf("answering what nobody asked: %v", err)
	}
	sent := url.Values{"SAMLResponse": {response}, "RelayState": {s.w.appOf(s.Company.product.ID)}}
	if a.Fake != nil {
		a.Fake(sent)
	}
	return &pb.RedirectAnswer{SamlResponse: sent.Get("SAMLResponse"), State: sent.Get("RelayState")}
}
