//go:build e2e || load

package ways

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/oauth"
)

// Outside is where the servers stand that the service calls out to. They are on loopback and speak TLS with
// certificates of the World's own, which the service is told to trust: it calls nothing that has no TLS, and the
// journeys do not ask it to.
type Outside struct {
	t     testing.TB
	Roots *x509.CertPool
	// Allowed is what the service may reach on this machine. Everything else on loopback stays refused, as in
	// production.
	Allowed []netip.Prefix
	root    authority
	mu      sync.Mutex
	hosts   map[string]*Server
	// newest is how many requests each server keeps at least, or zero for all.
	newest int
}

// Server is one server outside: Google, a company's sign-in, a tool, a listener.
type Server struct {
	Name string
	URL  string
	// changed rings when the mood changes, for the calls that hang.
	changed *bell
	mu      sync.Mutex
	mood    Mood
	// handler is nil until somebody serves the name.
	handler http.Handler
	seen    []taken
	// times is how often each path was asked for, also by the requests that were let go.
	times map[string]int
	// newest is how many requests are kept at least, once there are too many. None is let go where it is zero.
	newest int
}

// taken is one request a server got, and its body.
type taken struct {
	request *http.Request
	body    []byte
}

// Mood is how a server outside behaves.
type Mood int

// A server answers, or answers with an error of its own, or takes the call and never answers, or is not there at all.
const (
	Well Mood = iota
	Failing
	Hanging
	Gone
)

// The paths a provider has its calls at. A provider that signs its tokens has the keys, and one that does not has the
// person and their addresses.
const (
	authorizePath = "/authorize"
	tokenPath     = "/token"
	keysPath      = "/keys"
	userPath      = "/user"
	userMailPath  = "/user/emails"
)

// providerNames are the providers whose addresses the service knows by itself. A World tells it others, on servers
// that are not there until a journey serves them.
var providerNames = []string{"google", "apple", "microsoft", "github", "x"}

// providerHost is the name a provider's server has in a World.
func providerHost(name string) string { return name + ".example" }

// newOutside makes the certificates a World's servers show.
func newOutside(t testing.TB) *Outside {
	t.Helper()
	root, err := newAuthority()
	if err != nil {
		t.Fatalf("making the certificates of the servers outside: %v", err)
	}
	own := ownLoopback(t)
	o := &Outside{
		t: t, Roots: x509.NewCertPool(), Allowed: []netip.Prefix{netip.PrefixFrom(own, own.BitLen())},
		root: root, hosts: map[string]*Server{},
	}
	o.Roots.AddCert(root.certificate)
	for _, name := range providerNames {
		o.hosts[providerHost(name)] = o.open(providerHost(name), Gone)
	}
	return o
}

// ownLoopback is an address of this machine that is not the usual one, so that allowing it allows none of the ports
// the tests and the service listen on. Linux has many of them, and a Mac has the one of IPv6.
func ownLoopback(t testing.TB) netip.Addr {
	t.Helper()
	var none error
	for _, address := range []string{"127.0.0.2", "::1"} {
		own := netip.MustParseAddr(address)
		listener, err := listenOn(t.Context(), own)
		if err != nil {
			none = errors.Join(none, err)
			continue
		}
		_ = listener.Close()
		return own
	}
	t.Fatalf("this machine has no second address on loopback: %v", none)
	return netip.Addr{}
}

func listenOn(ctx context.Context, address netip.Addr) (net.Listener, error) {
	var config net.ListenConfig
	return config.Listen(ctx, "tcp", netip.AddrPortFrom(address, 0).String())
}

// authority signs the certificates of one World.
type authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

func newAuthority() (authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return authority{}, fmt.Errorf("make a key: %w", err)
	}
	template := certificateFor("root.example")
	template.IsCA, template.BasicConstraintsValid = true, true
	template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageCertSign, nil
	made, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return authority{}, fmt.Errorf("make a certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(made)
	if err != nil {
		return authority{}, fmt.Errorf("read a certificate: %w", err)
	}
	return authority{certificate, key}, nil
}

// vouch makes a certificate for one name.
func (a authority) vouch(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("make a key: %w", err)
	}
	made, err := x509.CreateCertificate(rand.Reader, certificateFor(name), a.certificate, key.Public(), a.key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("make a certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{made}, PrivateKey: key}, nil
}

// Serve opens a server under a name, such as "idp.acme.example", and answers with handler while its mood is Well. A
// name is served once: a second server under it fails the test.
func (o *Outside) Serve(name string, handler http.Handler) *Server {
	o.t.Helper()
	name = strings.ToLower(name)
	o.mu.Lock()
	defer o.mu.Unlock()
	h, there := o.hosts[name]
	if !there {
		h = o.open(name, Well)
		o.hosts[name] = h
	}
	if !h.answerWith(handler) {
		o.t.Fatalf("two servers are opened as %s", name)
	}
	return h
}

// answersWithin bounds how long a caller may take to say what it asks.
const answersWithin = 10 * time.Second

// open starts a server that ends with the test.
func (o *Outside) open(name string, mood Mood) *Server {
	o.t.Helper()
	certificate, err := o.root.vouch(name)
	if err != nil {
		o.t.Fatalf("making the certificate of %s: %v", name, err)
	}
	listener, err := listenOn(o.t.Context(), o.Allowed[0].Addr())
	if err != nil {
		o.t.Fatalf("opening a port for %s: %v", name, err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		o.t.Fatalf("reading the port of %s: %v", name, err)
	}
	h := &Server{Name: name, URL: "https://" + net.JoinHostPort(name, port), changed: newBell(), mood: mood, newest: o.newest}
	server := &http.Server{
		Handler:           h,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: answersWithin,
		// A caller that does not trust it, or leaves, is what the journeys are about and no news.
		ErrorLog:  log.New(io.Discard, "", 0),
		Protocols: new(http.Protocols),
	}
	// Every call comes on a connection of its own, so that each meets the mood of its moment.
	server.Protocols.SetHTTP1(true)
	server.SetKeepAlivesEnabled(false)
	ended := make(chan error, 1)
	go func() { ended <- server.ServeTLS(entrance{listener, h}, "", "") }()
	o.t.Cleanup(func() {
		_ = server.Close() // It also lets go of the calls that hang, as their connections end.
		if err := <-ended; !errors.Is(err, http.ErrServerClosed) {
			o.t.Errorf("serving %s: %v", name, err)
		}
	})
	return h
}

// entrance is the listener of a Server. While the server is Gone, whoever comes is sent away before a word is said.
type entrance struct {
	net.Listener
	h *Server
}

// Accept waits for a caller the server takes.
func (d entrance) Accept() (net.Conn, error) {
	for {
		conn, err := d.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if d.h.now() != Gone {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// keeps makes every server, also those opened later, keep at least that many of its newest requests, and let older ones
// go.
func (o *Outside) keeps(newest int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.newest = newest
	for _, h := range o.hosts {
		h.newest = newest
	}
}

// answerWith makes a server answer from now on, and says whether nobody did so before.
func (h *Server) answerWith(handler http.Handler) bool {
	h.mu.Lock()
	first := h.handler == nil
	if first {
		h.handler, h.mood = handler, Well
	}
	h.mu.Unlock()
	h.changed.ring()
	return first
}

func (h *Server) now() Mood {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.mood
}

// Is changes how the server behaves from now on. Calls that hang are let go when it is no longer Hanging.
func (h *Server) Is(m Mood) {
	h.mu.Lock()
	h.mood = m
	h.mu.Unlock()
	h.changed.ring()
}

// ServeHTTP keeps a request and answers it as the mood is.
func (h *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // The caller left in the middle of it.
	}
	h.keep(taken{withBody(r, body), body})
	for {
		changed := h.changed.next()
		switch h.now() {
		case Failing:
			http.Error(w, "this server is broken", http.StatusInternalServerError)
			return
		case Gone:
			panic(http.ErrAbortHandler)
		case Hanging:
			select {
			case <-changed:
			case <-r.Context().Done():
				return
			}
		default:
			h.handler.ServeHTTP(w, withBody(r, body))
			return
		}
	}
}

// keep writes down a request. Of a World that measures it lets the older half go, once there are twice as many as that
// one keeps.
func (h *Server) keep(one taken) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.times == nil {
		h.times = map[string]int{}
	}
	h.times[one.request.URL.Path]++
	h.seen = append(h.seen, one)
	if h.newest > 0 && len(h.seen) == 2*h.newest {
		h.seen = slices.Clone(h.seen[h.newest:])
	}
}

// Times is how often this server was asked for a path, also by requests a World that measures let go.
func (h *Server) Times(path string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.times[path]
}

// withBody is a copy of a request that was read, with the whole body to read again. GetBody gives it once more.
func withBody(r *http.Request, body []byte) *http.Request {
	c := r.Clone(r.Context())
	c.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	c.Body = io.NopCloser(bytes.NewReader(body))
	return c
}

// Asked returns the requests this server got for a path, oldest first. A World that measures has only the newest.
func (h *Server) Asked(path string) []*http.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	var asked []*http.Request
	for _, t := range h.seen {
		if t.request.URL.Path == path {
			asked = append(asked, withBody(t.request, t.body))
		}
	}
	return asked
}

// LookupNetIP answers the service's questions about where a server is. A name nobody opened is not there, whatever the
// machine's own resolver would say.
func (o *Outside) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, there := o.hosts[inZone(host)]; !there {
		return nil, noSuchName(host)
	}
	return []netip.Addr{o.Allowed[0].Addr()}, nil
}

// providers says where each provider is reached.
func (o *Outside) providers() oauth.Endpoints {
	o.mu.Lock()
	defer o.mu.Unlock()
	at := func(name string) oauth.Endpoint {
		url := o.hosts[providerHost(name)].URL
		return oauth.Endpoint{
			Authorization: url + authorizePath, Token: url + tokenPath, Keys: url + keysPath,
			User: url + userPath, UserMail: url + userMailPath, Issuer: url,
		}
	}
	all := oauth.Endpoints{
		Google: at("google"), Apple: at("apple"), Microsoft: at("microsoft"), GitHub: at("github"), X: at("x"),
	}
	all.Microsoft.Issuer += "/%s/v2.0"
	return all
}

// DNS answers the service's questions about names: the record that verifies a domain, and what a sender must publish.
type DNS struct {
	mu   sync.Mutex
	text map[string][]string
	down bool
}

func newDNS() *DNS { return &DNS{text: map[string][]string{}} }

// inZone is a name as a zone has it: in lower case and without a last dot.
func inZone(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

func noSuchName(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// Publish sets the TXT records of a name in place of what was there. None removes the name.
func (d *DNS) Publish(name string, records ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(records) == 0 {
		delete(d.text, inZone(name))
		return
	}
	d.text[inZone(name)] = slices.Clone(records)
}

// Down makes every question fail as an unreachable server does, or stops doing so. It is not the same as a name with no
// records, and nothing may be lost because of it.
func (d *DNS) Down(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
}

// LookupTXT answers for the service.
func (d *DNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	records, there := d.text[inZone(name)]
	if !there {
		return nil, noSuchName(name)
	}
	return slices.Clone(records), nil
}

// Listener is another service of the product's, which hears its events, as the one that keeps the product's own list
// of people does.
type Listener struct {
	w       *World
	product *Product
	host    *Server
	mu      sync.Mutex
	secret  string
	heard   []delivered
	// twice counts what came again, as an event is delivered at least once.
	twice int
}

// delivered is one event, and the whole of what came with it.
type delivered struct {
	identity.Event
	body string
}

// listen subscribes a new listener to every event of a product.
func (w *World) listen(p *Product) *Listener {
	w.T.Helper()
	l := &Listener{w: w, product: p}
	l.host = w.Outside.Serve("events."+strings.ToLower(p.Name)+".example", l)
	all := Do(w, p.Owner.DescribeProjectSettings, &pb.DescribeProjectSettingsRequest{ProjectId: p.ID})
	made := Do(w, p.Owner.CreateProjectWebhookSubscription, &pb.CreateProjectWebhookSubscriptionRequest{
		ProjectId: p.ID, Url: l.host.URL + "/events", EventTypes: all.GetEventTypes(),
	})
	w.secret("what signs the events of "+p.Name, made.GetSigningSecret())
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secret = made.GetSigningSecret()
	return l
}

// ServeHTTP takes one event that is signed with the listener's secret, and keeps it once.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return // The caller left in the middle of it.
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !events.VerifySignature(l.secret, body, r.Header.Get(events.SignatureHeader)) {
		http.Error(w, "the signature does not fit", http.StatusUnauthorized)
		return
	}
	came := delivered{body: string(body)}
	if err := json.Unmarshal(body, &came.Event); err != nil {
		l.w.T.Errorf("a listener was sent an event it cannot read: %v", err)
		http.Error(w, "this is no event", http.StatusBadRequest)
		return
	}
	if slices.ContainsFunc(l.heard, func(d delivered) bool { return d.ID == came.ID }) {
		l.twice++
		return
	}
	l.heard = append(l.heard, came)
	if l.w.setup.working {
		l.forget(came.Type)
	}
}

// forget lets the older half of one kind go, once there are twice as many as a World that measures keeps.
func (l *Listener) forget(kind string) {
	same := 0
	for _, d := range l.heard {
		if d.Type == kind {
			same++
		}
	}
	if same < 2*newestEvents {
		return
	}
	l.heard = slices.DeleteFunc(l.heard, func(d delivered) bool {
		old := d.Type == kind && same > newestEvents
		if old {
			same--
		}
		return old
	})
}

// Heard settles, and returns the events of one type in the order they were written, or of every type where kind is
// empty.
func (l *Listener) Heard(kind string) []identity.Event {
	l.w.T.Helper()
	l.w.Settle()
	l.mu.Lock()
	all := slices.Clone(l.heard)
	l.mu.Unlock()
	slices.SortFunc(all, func(a, b delivered) int { return cmp.Or(cmp.Compare(a.AtMs, b.AtMs), cmp.Compare(a.ID, b.ID)) })
	var heard []identity.Event
	for _, d := range all {
		if wrong := d.wrongFor(l.product.ID); wrong != "" {
			l.w.T.Errorf("a listener was told %q, which is %s", d.Type, wrong)
		}
		if kind == "" || d.Type == kind {
			heard = append(heard, d.Event)
		}
	}
	// The setting is asked for only where it says something: a product that never set it has addresses in its tokens.
	at := slices.IndexFunc(all, delivered.namesSomebody)
	if at >= 0 && string(l.product.Setting("ways.address_in_tokens")) == "false" {
		l.w.T.Errorf("a listener was told %q with an address, which this product keeps out of its tokens", all[at].Type)
	}
	return heard
}

// wrongFor says why a listener of this project must not have been told an event, or nothing.
func (d delivered) wrongFor(projectID string) string {
	switch {
	case !slices.Contains(identity.EventTypes, d.Type) && !events.EventType(d.Type).Valid():
		return "no type anybody could subscribe to"
	case d.ProjectID != projectID:
		return "an event of another product"
	default:
		return ""
	}
}

// namesSomebody says whether an address came with an event. What one about a domain names is the domain, and nobody's
// address.
func (d delivered) namesSomebody() bool {
	return !strings.HasPrefix(d.Type, "domain.") && (d.Address != "" || strings.Contains(d.body, "@"))
}
