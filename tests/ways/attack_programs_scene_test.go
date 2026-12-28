//go:build e2e

package ways

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
)

// Where programs, services and browsers meet the product. They are written out here, and not taken from the service, so
// that whoever moves one finds out that every program has to be told.
const (
	programAttackAsksAt      = "/oauth/authorize"
	programAttackTokensAt    = "/oauth/token"
	programAttackRegistersAt = "/oauth/register"
	programAttackCodesAt     = "/oauth/device_authorization"
	programAttackCodePage    = "/oauth/device"
)

const (
	// programAttackReads and programAttackWrites are the two things that the messages service lets programs do.
	programAttackReads  = "messages:read"
	programAttackWrites = "messages:write"
	// programAttackNothing is all that a service is told of a token that is worth nothing.
	programAttackNothing = `{"active":false}`
	// programAttackKeeps is for how long a server may go by what it read of a token before.
	programAttackKeeps = 10 * time.Second
	// programAttackMinute is what the limits on programs are counted by.
	programAttackMinute = time.Minute + time.Second
)

// programAttack is a product with one service, and Alice, who lets the program that they know work there. Mallory is a
// person like any other, with an account of their own.
type programAttack struct {
	w        *World
	messages *ProgramService
	// helper is Alice's program, and works what it has.
	helper         *Program
	alice, mallory *Device
	works          *Connected
}

// newProgramAttack begins with Alice's program at work.
func newProgramAttack(t *testing.T, options ...Option) *programAttack {
	t.Helper()
	w := New(t, append([]Option{Set("ways.programs.on", true)}, options...)...)
	s := &programAttack{w: w, messages: w.Product.AddProgramService("Messages")}
	s.helper = w.Product.NewProgram("Notes Helper", ByItsAddress)
	s.alice, s.mallory = w.Person("alice@example.com").SignUp(), w.Person("mallory@example.net").SignUp()
	s.works = s.helper.Asks(s.alice, s.messages, programAttackReads, programAttackWrites).Yes()
	return s
}

// goesOn checks that Alice's own program still works. An attack is not kept off by ending what is Alice's.
func (s *programAttack) goesOn() {
	s.w.T.Helper()
	programAttackGoesOn(s.works)
}

// programAttackGoesOn checks that a program renews, and that its service does what it asks.
func programAttackGoesOn(c *Connected) {
	c.Program.w.T.Helper()
	if refused := c.Renews(); refused != "" {
		c.Program.w.T.Errorf("%s works for its own person, and may not go on: %q", c.Program.Name, refused)
		return
	}
	Equal(c.Program.w.T, "what the service answers "+c.Program.Name, c.Calls(c.Scopes[0]), http.StatusOK)
}

// programAttackSaid is what came back for a request that somebody wrote by hand.
type programAttackSaid struct {
	status int
	header http.Header
	body   string
	fault  error
}

// String is what a failure prints: the status, the word and the sentence, and never a token or a code.
func (a programAttackSaid) String() string {
	if a.fault != nil {
		return "no answer: " + a.fault.Error()
	}
	var says struct {
		Word        string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal([]byte(a.body), &says) // A page has no word, and its status says enough.
	return fmt.Sprintf("%d %s %q", a.status, says.Word, says.Description)
}

// word is the error in the words of the standards, and empty where there is none.
func (a programAttackSaid) word() string {
	var says struct {
		Word string `json:"error"`
	}
	_ = json.Unmarshal([]byte(a.body), &says)
	return says.Word
}

// isRefused checks that an answer is a refusal in the words of the standards, and holds nothing else.
func (a programAttackSaid) isRefused(w *World, what string, status int, word string) {
	w.T.Helper()
	if a.fault != nil || a.status != status || a.word() != word {
		w.T.Errorf("%s must be refused with %d %s, and got %s", what, status, word, a)
	}
	var says map[string]any
	if err := json.Unmarshal([]byte(a.body), &says); err != nil {
		w.T.Errorf("%s is answered with what no program reads: %v", what, err)
		return
	}
	for name := range says {
		if name != "error" && name != "error_description" {
			w.T.Errorf("%s is refused, and the refusal has %q in it too", what, name)
		}
	}
}

// programAttackSend makes one request as it is written, and follows nothing. It fails no test, so that many may be sent
// at once.
func programAttackSend(w *World, d *Device, method, address, body string, header http.Header) programAttackSaid {
	r, err := http.NewRequestWithContext(w.T.Context(), method, address, strings.NewReader(body))
	if err != nil {
		return programAttackSaid{fault: withoutAddress(err)}
	}
	maps.Copy(r.Header, header)
	res, err := (&http.Client{Transport: w.transport(d), CheckRedirect: staysThere, Timeout: answersWithin}).Do(r)
	if err != nil {
		return programAttackSaid{fault: withoutAddress(err)}
	}
	defer func() { _ = res.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(res.Body, programMostRead))
	if err != nil {
		return programAttackSaid{fault: err}
	}
	return programAttackSaid{status: res.StatusCode, header: res.Header, body: string(text)}
}

// programAttackOpens is what the browser of a device gets at an address of the product, before it is sent on.
func programAttackOpens(d *Device, address string) programAttackSaid {
	return programAttackSend(d.w, d, http.MethodGet, address, "", nil)
}

// programAttackPosts sends a form as it is written, from a network.
func programAttackPosts(p *Product, network, path string, form url.Values) programAttackSaid {
	header := http.Header{}
	header.Set("Content-Type", "application/x-www-form-urlencoded")
	header.Set("X-Forwarded-For", network)
	return programAttackSend(p.w, nil, http.MethodPost, "https://"+p.Host+path, form.Encode(), header)
}

// programAttackTrade is the form that trades the code of a request, as the program that asked sends it.
func programAttackTrade(k *ProgramAsk, code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {k.verifier}, "redirect_uri": {k.Program.Back},
		"client_id": {k.Program.id()}, "resource": {k.Service.Server.URL},
	}
}

// programAttackRenewal is the form that renews, by a program with no secret.
func programAttackRenewal(g *Program, s *ProgramService, refresh string) url.Values {
	return url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {g.id()}, "resource": {s.Server.URL},
	}
}

// programAttackPoll is the form that asks whether somebody typed a code.
func programAttackPoll(g *Program, poll string) url.Values {
	return url.Values{"grant_type": {programByCode}, "device_code": {poll}, "client_id": {g.id()}}
}

// programAttackCode says yes, and is the code that the program was brought and has not traded.
func programAttackCode(k *ProgramAsk, answering ...Answering) string {
	w := k.Program.w
	w.T.Helper()
	code, refused, err := k.arrives(Do(w, k.Device.AnswerProgram, k.said(true, answering...)).GetRedirectUri())
	if err != nil || refused != "" {
		w.T.Fatalf("%s was let in, and got no code: %q, %v", k.Program.Name, refused, err)
	}
	return code
}

// programAttackAsks is what the product tells a service of a token, as it was sent.
func programAttackAsks(s *ProgramService, token string) programAttackSaid {
	s.mu.Lock()
	id, secret := s.Row.GetResourceServerId(), s.Secret
	s.mu.Unlock()
	return programAttackAsksAs(s.product, id, secret, token, s.network)
}

// programAttackAsksAs is programAttackAsks by whoever says that they are a service.
func programAttackAsksAs(p *Product, id, secret, token, network string) programAttackSaid {
	header := http.Header{}
	header.Set("Content-Type", "application/x-www-form-urlencoded")
	header.Set("X-Forwarded-For", network)
	word := url.QueryEscape(id) + ":" + url.QueryEscape(secret)
	header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(word)))
	form := url.Values{"token": {token}}
	return programAttackSend(p.w, nil, http.MethodPost, "https://"+p.Host+programWorthPath, form.Encode(), header)
}

// programAttackIsNothing checks that a service is told of a token that it is worth nothing, and not a word more.
func programAttackIsNothing(w *World, what string, said programAttackSaid) {
	w.T.Helper()
	if said.fault != nil || said.status != http.StatusOK || strings.TrimSpace(said.body) != programAttackNothing {
		w.T.Errorf("%s must be worth nothing, and the service is told %s, %d letters long", what, said, len(said.body))
	}
}

// programAttackIsDead checks that a token is worth nothing on every server, once what each remembers has run out.
func programAttackIsDead(s *ProgramService, what, token string) {
	s.w.T.Helper()
	s.w.Clock.Pass(programAttackKeeps)
	for range s.w.running() {
		programAttackIsNothing(s.w, what, programAttackAsks(s, token))
	}
}

// programAttackIsAlive checks that a service still takes a token.
func programAttackIsAlive(s *ProgramService, what, token string) {
	s.w.T.Helper()
	said := programAttackAsks(s, token)
	worth, err := programWorthIn(said.status, []byte(said.body))
	if said.fault != nil || err != nil || !worth.Active {
		s.w.T.Errorf("%s must be good, and the service is told %s: %v", what, said, err)
	}
}

// programAttackTakes lets a company's people use programs, those that show a code and those that change something too.
func programAttackTakes(changes ...func(*pb.ProgramRule)) Change {
	return func(r *pb.TenantRule) {
		r.Programs = &pb.ProgramRule{
			Allowed: pb.ProgramsAllowed_PROGRAMS_ALLOWED_ANY, ChangesAllowed: true, CodesAllowed: true, TokensByHandAllowed: true,
		}
		for _, change := range changes {
			change(r.Programs)
		}
	}
}

// programAttackMails is how many letters of a kind came to somebody.
func programAttackMails(d *Device, kind string) int {
	n := 0
	for _, letter := range d.w.Post.To(d.Person.Names[0]) {
		if letter.Kind == kind {
			n++
		}
	}
	return n
}

// programAttackLines is how many lines of a kind the audit list has, for whomever.
func programAttackLines(w *World, kind string) int {
	return w.Database.Kept("audit_events", "event_type = '"+kind+"'")
}

// programAttackStaff is the owner of the product at the console, with a proof of a moment ago.
func programAttackStaff(p *Product) *Device {
	p.w.T.Helper()
	owner := p.signedInOwner()
	owner.Recently()
	return owner
}

// programAttackSays has the product's staff say something of a program.
func programAttackSays(p *Product, clientID string, word pb.ProgramWord, name, why string) {
	p.w.T.Helper()
	Do(p.w, programAttackStaff(p).SetProjectProgram, &pb.SetProjectProgramRequest{
		ProjectId: p.ID, ClientId: clientID, Word: word, Name: name, Reason: why,
	})
}

// programAttackTokenByHand asks for a token of the kind that somebody copies into a script.
func programAttackTokenByHand(s *ProgramService, name string) *pb.CreateProgramTokenRequest {
	return &pb.CreateProgramTokenRequest{
		Name: name, Resource: s.Server.URL, Scopes: []string{s.scopes()[0]}, ClientRequestId: randomHex(16),
	}
}

// programAttackMakes has somebody make a token by hand, and returns it.
func programAttackMakes(d *Device, req *pb.CreateProgramTokenRequest) (*pb.ProgramGrant, string) {
	d.w.T.Helper()
	d.Recently()
	made := Do(d.w, d.CreateProgramToken, req)
	d.w.secret("a token made by hand", made.GetToken())
	return made.GetGrant(), made.GetToken()
}

// programAttackAsker is a client with somebody's token that calls from a network of its own each time it is made.
func programAttackAsker(d *Device) Client {
	header := oneHeader("Authorization", "Bearer "+d.Access)
	header.Set("X-Forwarded-For", d.w.newNetwork())
	return d.w.client(d.w.Product.Host, header)
}

// programAttackNotThere checks that a request that is somebody else's cannot be told from one that never was, whatever
// is done to it.
func programAttackNotThere(w *World, what string, who Client, theirs string) {
	w.T.Helper()
	const never = "0123456789abcdef0123456789abcdef"
	ask := func(id string) []*Refusal {
		return []*Refusal{
			Refused(w, who.GetAskingProgram, &pb.GetAskingProgramRequest{
				Asked: &pb.GetAskingProgramRequest_RequestId{RequestId: id},
			}, connect.CodeNotFound, refusal.ProgramRequestUnknown),
			Refused(w, who.AnswerProgram, &pb.AnswerProgramRequest{
				RequestId: id, ExpectedRevision: 1, Yes: true, Scopes: []string{programAttackReads},
			}, connect.CodeNotFound, refusal.ProgramRequestUnknown),
			Refused(w, who.AnswerProgram, &pb.AnswerProgramRequest{RequestId: id, ExpectedRevision: 1},
				connect.CodeNotFound, refusal.ProgramRequestUnknown),
		}
	}
	nobodys := ask(never)
	for i, refused := range ask(theirs) {
		attackAlike(w, what+[]string{", read", ", answered with a yes", ", answered with a no"}[i], refused, nobodys[i])
	}
}

// programAttackNames answers the service's questions about names. Those in leads are whoever's who runs them, and lead
// where they like, one address for each question and the last one from then on. All others are the servers outside.
type programAttackNames struct {
	others *Outside

	mu    sync.Mutex
	leads map[string][]string
	asked map[string]int
}

// LookupNetIP says where a name leads now.
func (n *programAttackNames) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	to, is := n.leads[host]
	if !is {
		return n.others.LookupNetIP(ctx, network, host)
	}
	at := min(n.asked[host], len(to)-1)
	n.asked[host]++
	return []netip.Addr{netip.MustParseAddr(to[at])}, nil
}

// lead has a name lead to addresses from now on.
func (n *programAttackNames) lead(host string, to ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.leads[host] = to
	delete(n.asked, host)
}

// programAttackLeads puts a service in the World's place that asks somebody else where names lead. Whoever runs a name
// says that by it, and the usual servers outside are found as before.
func programAttackLeads(w *World) *programAttackNames {
	w.T.Helper()
	names := &programAttackNames{others: w.Outside, leads: map[string][]string{}, asked: map[string]int{}}
	raceOnly(w, raceServer(w, func(o *identityserver.Options) { o.Outside.Resolver = names }))
	return names
}

// programAttackInside is a port of this machine that nothing outside may reach. It counts who comes.
type programAttackInside struct {
	port string
	came atomic.Int64
}

// newProgramAttackInside opens the port at the usual loopback address, which no World allows.
func newProgramAttackInside(w *World) *programAttackInside {
	w.T.Helper()
	listener, err := listenOn(w.T.Context(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		w.T.Fatalf("opening a port inside: %v", err)
	}
	inside := &programAttackInside{}
	if _, inside.port, err = net.SplitHostPort(listener.Addr().String()); err != nil {
		w.T.Fatalf("reading the port inside: %v", err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			came, err := listener.Accept()
			if err != nil {
				return // The test is over.
			}
			inside.came.Add(1)
			_ = came.Close()
		}
	}()
	w.T.Cleanup(func() {
		_ = listener.Close()
		<-ended
	})
	return inside
}

// programAttackGroup makes a group of a company, with people in it.
func programAttackGroup(admin *Visit, name string, people ...*Device) string {
	w := admin.w
	w.T.Helper()
	admin.Device.Recently()
	made := Do(w, admin.SetTenantGroup, &pb.SetTenantGroupRequest{
		TenantId: admin.Company.ID, Name: name, ClientRequestId: randomHex(16),
	}).GetGroup().GetGroupId()
	if len(people) > 0 {
		programAttackJoins(admin, made, people...)
	}
	return made
}

// programAttackJoins puts people into a group.
func programAttackJoins(admin *Visit, group string, people ...*Device) {
	admin.w.T.Helper()
	Do(admin.w, admin.ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{
		TenantId: admin.Company.ID, GroupId: group, AddUserIds: programAttackIDs(people),
	})
}

// programAttackLeft takes people out of a group.
func programAttackLeft(admin *Visit, group string, people ...*Device) {
	admin.w.T.Helper()
	admin.Device.Recently()
	Do(admin.w, admin.ChangeTenantGroupMembers, &pb.ChangeTenantGroupMembersRequest{
		TenantId: admin.Company.ID, GroupId: group, RemoveUserIds: programAttackIDs(people),
	})
}

func programAttackIDs(people []*Device) []string {
	ids := make([]string, 0, len(people))
	for _, d := range people {
		ids = append(ids, d.Person.ID)
	}
	return ids
}

// programAttackState is what a place on the page says of itself, and unspecified where the page does not have it.
func programAttackState(sees *pb.GetAskingProgramResponse, tenantID string) pb.ProgramPlaceState {
	return programPlace(sees, tenantID).GetState()
}
