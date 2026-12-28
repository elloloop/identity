//go:build e2e || load

package ways

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/pkg/jwt"
)

// consoleProject is the project whose accounts own products.
const consoleProject = "console"

// What a domain publishes so that the host's relay may send for it: the name its SPF record includes, and a DKIM key
// that is the relay's own.
const (
	relayInclude = "spf.relay.example"
	relayKeyName = "s1._domainkey"
	relayKeyHost = "s1.relay.example"
	relayKey     = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
)

// provedFor is how long a sign-in of the host's staff or of a product's owner is used here before they sign in again.
// It is far shorter than what a project calls recent unless told otherwise.
const provedFor = 5 * time.Minute

// letsProductsBeOwned sets what a server needs before its host can hand a product to an owner: the console and the
// project of its accounts, and what the host's mail leaves with.
func letsProductsBeOwned(c *identityserver.Config) {
	c.ConsoleEnabled, c.DeveloperProjectID = true, consoleProject
	c.SMTPFrom = "login@identity.example"
	c.EmailRelaySPF, c.EmailRelayDKIM = relayInclude, relayKeyName+"="+relayKeyHost
}

// hosting is whoever runs the service of a World: its staff, the console where the owners of products have their
// accounts, and the products.
type hosting struct {
	w *World

	// turn is held while somebody signs in, or while the staff or the console are set up.
	turn     sync.Mutex
	admin    *Device
	keys     []Key
	signedIn time.Time
	console  *Product

	// listed guards products, which the relay reads while a call is on its way.
	listed   sync.Mutex
	products []*Product

	// provided guards providers, by their names: the servers of those a journey asked for.
	provided  sync.Mutex
	providers map[string]*Provider
}

// hosting is the World's host. The first product brings it, and every other one is of the same.
func (w *World) hosting() *hosting {
	if w.Product == nil || w.Product.host == nil {
		return &hosting{w: w}
	}
	return w.Product.host
}

// site is the domain of a project of this name.
func site(name string) string { return strings.ToLower(name) + ".example" }

// product is a project of this host's, with the address people sign in at. It has no id until the host made it.
func (h *hosting) product(id, name string) *Product {
	p := &Product{w: h.w, host: h, ID: id, Name: name, Host: "auth." + site(name)}
	p.Client = h.w.client(p.Host, nil)
	return p
}

// takes adds a product to those of this host.
func (h *hosting) takes(p *Product) {
	h.listed.Lock()
	defer h.listed.Unlock()
	h.products = append(h.products, p)
}

// all are the products of this host, and the console, in the order they were made.
func (h *hosting) all() []*Product {
	h.listed.Lock()
	defer h.listed.Unlock()
	return append([]*Product(nil), h.products...)
}

// client calls a host of the service as somebody without a device: an app before anybody signed in, or another
// service. sent goes with every call.
func (w *World) client(host string, sent http.Header) Client {
	add := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, r connect.AnyRequest) (connect.AnyResponse, error) {
			maps.Copy(r.Header(), sent)
			return next(ctx, r)
		}
	})
	return identityv1connect.NewIdentityServiceClient(
		&http.Client{Transport: w.transport(nil)}, "https://"+host, connect.WithInterceptors(add),
	)
}

// oneHeader is a header with one value.
func oneHeader(name, value string) http.Header {
	h := http.Header{}
	h.Set(name, value)
	return h
}

// staffed is the first of the host's staff, whose sign-in with two steps is new enough for each of their calls.
func (h *hosting) staffed() Client {
	h.w.T.Helper()
	h.turn.Lock()
	defer h.turn.Unlock()
	if h.admin == nil {
		h.admin, h.keys = h.firstOfStaff()
		h.signedIn = h.w.Clock.Now()
	}
	if h.w.Clock.Now().Sub(h.signedIn) >= provedFor {
		h.admin.SignIn(h.keys...)
		h.signedIn = h.w.Clock.Now()
	}
	return h.admin.Client
}

// firstOfStaff makes the host's first platform admin as a set-up script does, and signs them in with their password and
// an authenticator. Those are the keys they sign in with from then on.
//
// The person alone could not begin. Staff prove two steps for every call, an authenticator is listed under the name of
// its project, and the staff's project has no name until one of them gives it one. So the script makes a machine of
// that person's beside them, which proves itself by its key, and it is the machine that gives the project its name and
// its address.
func (h *hosting) firstOfStaff() (*Device, []Key) {
	w := h.w
	w.T.Helper()
	const address = "admin@staff.example"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		w.T.Fatalf("making the key of a set-up script: %v", err)
	}
	written, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		w.T.Fatalf("writing the key of a set-up script: %v", err)
	}
	host := strings.TrimPrefix(issuerURL, "https://")
	made := Do(w, w.client(host, oneHeader(middleware.AdminAPISecretHeader, adminSecret)).CreateFirstPlatformAdmin,
		&pb.CreateFirstPlatformAdminRequest{
			Email:      address,
			MachineKey: &pb.AddNonHumanIdentityKeyRequest{Name: "Set-up", Algorithm: pb.KeyAlgorithm_KEY_ALGORITHM_ED25519, PublicKey: written},
		})
	w.secret("the password of the host's first admin", made.GetGeneratedPassword())

	// The project has no address yet, so its key says which one is meant.
	toStaff := oneHeader(middleware.ProjectKeyHeader, h.staffKey())
	entered := Do(w, w.client(host, toStaff).SignInNonHumanIdentity, &pb.SignInNonHumanIdentityRequest{
		Assertion: h.assertion(made.GetNonHumanIdentityId(), made.GetKeyId(), private),
	})
	token := entered.GetToken().GetAccessToken()
	w.secret("the token of a set-up script", token)
	toStaff.Set("Authorization", "Bearer "+token)
	script := w.client(host, toStaff)

	staff := h.product(staffProject, "Staff")
	h.addresses(script, staff)
	h.configure(script, staff, Setting{"look.name", staff.Name})

	who := staff.Person(address)
	who.ID = made.GetAdminId()
	d := who.Device("Office")
	password := Password{Name: address, Secret: made.GetGeneratedPassword()}
	d.SignIn(password)
	keys := []Key{password, d.MakeAuthenticator()}
	d.SignIn(keys...)
	return d, keys
}

// staffKey is the public key an app sends to say that it is for the staff's project. The server writes it down when it
// starts, for a host that has given the project no address yet.
func (h *hosting) staffKey() string {
	h.w.T.Helper()
	for _, line := range h.w.Log.all() {
		if line.Message != "staff_project_ensured" {
			continue
		}
		if key, is := line.ContextMap()["publishable_key"].(string); is && key != "" {
			return key
		}
	}
	h.w.T.Fatal("the line staff_project_ensured has no publishable_key, so nobody can reach the staff's project before it has an address")
	return ""
}

// assertion is what a machine signs in with, good for the half minute after now.
func (h *hosting) assertion(identityID, keyID string, key ed25519.PrivateKey) string {
	h.w.T.Helper()
	id, err := jwt.NewNonHumanIdentityJTI()
	if err != nil {
		h.w.T.Fatalf("making the id of an assertion: %v", err)
	}
	now := h.w.Clock.Now()
	signed, err := jwt.SignNonHumanIdentityAssertion(&jwt.NonHumanIdentityAssertion{
		Type: jwt.NonHumanIdentityAssertionType, KeyID: keyID,
		Issuer: identityID, Subject: identityID, Audience: jwt.NonHumanIdentityAudience(issuerURL, staffProject),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(), JWTID: id,
	}, key)
	if err != nil {
		h.w.T.Fatalf("signing in a set-up script: %v", err)
	}
	h.w.secret("what a set-up script signed in with", signed)
	return signed
}

// addresses gives a project the address its people sign in at, and the one its app is at. The host says they are the
// project's, so nobody is asked to prove it.
func (h *hosting) addresses(staff Client, p *Product) {
	h.w.T.Helper()
	for _, hostname := range []string{p.Host, "app." + site(p.Name)} {
		Do(h.w, staff.AdminAddProjectAuthDomain, &pb.AdminAddProjectAuthDomainRequest{
			ProjectId: p.ID, Hostname: hostname, IsPrimary: hostname == p.Host,
		})
	}
}

// configure writes settings as the host's staff do, who may write each of them, and leaves the others.
func (h *hosting) configure(staff Client, p *Product, values ...Setting) {
	h.w.T.Helper()
	now := Do(h.w, staff.GetProjectConfig, &pb.GetProjectConfigRequest{ProjectId: p.ID})
	tree, err := withValues(now.GetConfigJson(), values...)
	if err != nil {
		h.w.T.Fatalf("setting up %s: %v", p.Name, err)
	}
	version := now.GetVersion()
	saved := Do(h.w, staff.UpsertProjectConfig, &pb.UpsertProjectConfigRequest{
		ProjectId: p.ID, ConfigJson: h.w.asJSON(tree), ExpectedVersion: &version,
	})
	p.sees(saved.GetConfigJson())
}

// opens lets a project be used: it has addresses, anybody may sign up at it, its app may be returned to, passkeys are
// for its own site, and its mail and texts go the host's way.
func (h *hosting) opens(staff Client, p *Product, more ...Setting) {
	h.w.T.Helper()
	h.addresses(staff, p)
	app := "https://app." + site(p.Name)
	h.configure(staff, p, append([]Setting{
		{"access.mode", "open"},
		{"email_delivery.source", "host_default"},
		{"phone.sms.source", "host_default"},
		{"phone.whatsapp.source", "host_default"},
		{"passkey", map[string]string{"source": "project", "rp_id": site(p.Name), "rp_name": p.Name, "origin": app}},
		{"return_urls", map[string]any{"source": "project", "allowed": []string{app}}},
	}, more...)...)
	h.maySendFor(p.Host)
}

// looksLike are the settings by which people know a project: its name, who its mail is from, and where its links lead.
func looksLike(p *Product) []Setting {
	return []Setting{
		{"look.name", p.Name},
		{"look.sender_address", "login@" + p.Host},
		{"look.link_base", "https://app." + site(p.Name)},
	}
}

// maySendFor publishes what mailboxes look for before they take mail from a domain by the host's relay.
func (h *hosting) maySendFor(domain string) {
	h.w.DNS.Publish(relayKeyHost, relayKey)
	h.w.DNS.Publish(domain, "v=spf1 include:"+relayInclude+" ~all")
	h.w.DNS.Publish(relayKeyName+"."+domain, relayKey)
	h.w.DNS.Publish("_dmarc."+domain, "v=DMARC1; p=quarantine")
}

// maySend has the service look at the sender of a project, as it sends nothing under one it has not found ready. by is
// somebody who may ask.
func (h *hosting) maySend(by Client, p *Product) {
	h.w.T.Helper()
	sender := Do(h.w, by.CheckSender, &pb.CheckSenderRequest{ProjectId: p.ID}).GetSender()
	if sender.GetState() != message.SenderReady {
		h.w.T.Fatalf("the sender of %s is %q, and nothing can be sent: %v", p.Name, sender.GetState(), sender.GetFindings())
	}
}

// consoles is the console, where whoever owns a product has their account. It is set up when the first of them needs
// one.
func (h *hosting) consoles() *Product {
	h.w.T.Helper()
	staff := h.staffed()
	h.turn.Lock()
	defer h.turn.Unlock()
	if h.console != nil {
		return h.console
	}
	console := h.product(consoleProject, "Console")
	h.takes(console)
	h.opens(staff, console, looksLike(console)...)
	h.maySend(staff, console)
	h.console = console
	return console
}

// newOwner makes somebody an owner of a product, with an account at the console and a passkey.
func (h *hosting) newOwner(p *Product, address string) (*Device, *Passkey) {
	h.w.T.Helper()
	owner := h.consoles().Person(address).SignUp()
	key := owner.MakePasskey("Laptop")
	appointed := Do(h.w, h.staffed().AdminAppointProjectOwner, &pb.AdminAppointProjectOwnerRequest{
		ProjectId: p.ID, Method: "existing_account", UserId: owner.Person.ID,
	})
	if appointed.GetPending() != nil || appointed.GetMember() == nil {
		h.w.T.Fatalf("somebody with an account was made an owner of %s, and is none yet", p.Name)
	}
	return owner, key
}
