//go:build e2e || load

// Package ways runs the whole identity service and uses it as people do: through its calls and the mail and texts it
// sends, and through nothing else. A journey is one use case or one story told that way, so it keeps its worth when
// everything behind the calls is written again.
//
// # How a journey is written
//
// A journey starts with a World: one running service on a database of its own, with one product in it. Everything
// outside the service is there too and does what the journey says: a mail relay, texts, a clock, names in the DNS,
// Google, a company's own sign-in, its directory, the tools it opens, and a listener for events. Nothing leaves the
// machine.
//
// People come next. A Person has names, which are addresses and numbers they can read, and no account until they make
// one. What a person holds in their hand is a Device: the product's app, signed in or not. A Device at a company's
// door is a Visit, with that company's token. Both are the generated client with the right token on it, so every call
// of the contract is a method of theirs, and a call needs no helper to be used.
//
// Whatever proves somebody is a Key: a code to a name, a password, a passkey, an authenticator, a recovery code, an
// account at Google or at a company's sign-in. A Device takes any of them in the same two calls, as the service does.
//
// A call that must work is made with Do, and one that must be refused with Refused, which names the code and the
// reason. The caller sees only the code and the sentence, so Refused finds the reason in the service's own log line.
// Try is for a call that may do either, such as one of two at the same moment, and may be used on any goroutine.
//
// Time stands still until Clock.Pass moves it, and nothing runs by itself: Settle runs the work that is due, such as
// mail to send and events to deliver, until none is left. So no journey sleeps, and none fails because a machine was
// slow.
//
// This is a whole journey, for the use case where a member meets a rule their company has just made stricter:
//
//	func TestAMemberMeetsAStricterRule(t *testing.T) {
//		w := New(t)
//		bob := w.Person("bob@example.com")
//		acme := w.Company("Acme", bob, "acme.example")
//
//		// Alice has an account of her own, and adds the address Acme gave her.
//		alice := w.Person("alice@example.com", "alice@acme.example")
//		laptop := alice.SignUp()
//		laptop.Add(alice.Code("alice@acme.example"))
//		laptop.Join(acme)
//		laptop.Enter(acme)
//
//		// Bob asks every member for a passkey. The change is tried first, and says who it would keep out.
//		stricter := Members(Ways(pb.Way_WAY_PASSKEY))
//		Equal(t, "members without a way", acme.Admin().TryRule(stricter).GetMembersWithoutAWay(), int32(1))
//		acme.Admin().SetRule(stricter)
//
//		// Her account stays open, and Acme's door says what it still needs.
//		laptop.Works()
//		missing := laptop.CannotEnter(acme, refusal.EntryMoreProof)
//		Asks(t, missing.Steps(), pb.Way_WAY_PASSKEY)
//
//		// She makes a passkey, proves it, and is in without signing in again.
//		laptop.Prove(laptop.MakePasskey("Laptop"))
//		visit := laptop.Enter(acme)
//		Equal(t, "address in the token", visit.Claims().Email, "alice@acme.example")
//		Equal(t, "ways in the token", visit.Claims().AMR, []string{"swk", "user", "mfa"})
//
//		// Acme's admins read what happened.
//		acme.Admin().Audited("rule_changed", bob, nil)
//		acme.Admin().Audited("entered", alice, nil)
//	}
//
// # What a journey checks
//
// What each person sees, the token they get, what each company's admins read in its list, which mail came and what it
// says, and which events a listener heard. A refusal is checked as closely as an answer: its code, its reason, what it
// offers next, and that nothing changed. Where something must never be told, the journey reads what the wrong person
// is answered and finds it is what a stranger is answered.
package ways

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// World is one running service with one product in it, and everything outside the service that it talks to. It belongs
// to one test and is taken down with it.
type World struct {
	T testing.TB
	// Product is the project the journey happens in: its settings, its owner and what its other services sign in with.
	Product *Product
	Clock   *Clock
	// Post is the mail relay, and Texts what goes to phones.
	Post  *Post
	Texts *Texts
	// Events is a service of the product's that listens.
	Events *Listener
	DNS    *DNS
	// Outside is where the servers stand that the service calls: Google, a company's sign-in, a tool.
	Outside *Outside
	// Log is what the service wrote.
	Log *Log
	// Database is the tables. A journey asks it only whether a secret is in them, or stops it.
	Database *Database

	setup  setup
	signer jwt.Signer
	// turn counts the calls that were sent to a node.
	turn atomic.Uint64

	// mu guards what follows.
	mu      sync.Mutex
	nodes   []*Node
	secrets []secretOf
	// isSecret has the texts of the secrets.
	isSecret map[string]bool
	answered http.Header // of the last answer to a caller without a device
}

// setup is what the options of New ask for.
type setup struct {
	settings []Setting
	host     []func(*identityserver.Config)
	servers  int
	ownStore bool
	working  bool
}

// Option says how a World differs from the usual one.
type Option func(*setup)

// Setting is one value of the product's settings, by the path DescribeProjectSettings lists it under.
type Setting struct {
	Path  string
	Value any
}

// Set starts the product with one setting changed, such as Set("ways.companies", "staff").
func Set(path string, value any) Option {
	return func(s *setup) { s.settings = append(s.settings, Setting{path, value}) }
}

// Host changes the server's own settings, for the few things a product cannot set.
func Host(change func(*identityserver.Config)) Option {
	return func(s *setup) { s.host = append(s.host, change) }
}

// Servers runs n services on the one database, and sends each call to the next of them. A race between two calls is
// only a race when they meet in the database and not in one process.
func Servers(n int) Option {
	return func(s *setup) { s.servers = n }
}

// OwnDatabase gives the World a database server of its own, which it may stop and start.
func OwnDatabase() Option {
	return func(s *setup) { s.ownStore = true }
}

// Working has the services do what is due by their own timers, as at a host, where else a journey does it for them. It is
// for what measures: a service that has everything done each time somebody looks for a letter is busier than any host's.
//
// The World then keeps the newest of its own records only. An hour of work leaves more than fits in memory, and all of
// it would hide what the services keep.
func Working() Option {
	return func(s *setup) { s.working = true }
}

// What a World that measures keeps at least of its records.
const (
	newestLines   = 10_000
	newestSecrets = 10_000
	// newestAsked are the requests each server outside got.
	newestAsked = 1000
	// newestLetters are those that keep their words: of an older one there is still whom it went to, and when.
	newestLetters = 1000
	// newestEvents are those of each kind that a listener heard.
	newestEvents = 1000
)

// releasing is a test that lets go of what it cleans up. The testing package keeps every test that runs beside others,
// with its clean-ups, until the last one has ended, and a clean-up of a World holds its whole server.
type releasing struct{ testing.TB }

func (r releasing) Cleanup(end func()) {
	r.TB.Cleanup(func() {
		once := end
		end = nil
		once()
	})
}

// New starts a World. Its product allows every way, lets people make companies, and has a sender and a name; every
// other setting is as a new project starts.
func New(t testing.TB, options ...Option) *World {
	t.Helper()
	t = releasing{t}
	w := &World{T: t, setup: setup{servers: 1}}
	for _, o := range options {
		o(&w.setup)
	}
	w.Clock = newClock()
	w.signer = newSigner(t, w.Clock)
	w.Log = newLog(t)
	if w.setup.working {
		w.Log.newest = newestLines
	}
	t.Cleanup(w.printLog)
	w.DNS = newDNS()
	w.Outside = newOutside(t)
	if w.setup.working {
		w.Outside.keeps(newestAsked)
	}
	w.Post = newPost(w)
	w.Texts = newTexts(w)
	w.Database = newDatabase(t, w.setup.ownStore)
	// What was registered last ends first: the services stop, then their secrets are looked for in all they left, and
	// then the database goes.
	t.Cleanup(w.lookForSecrets)
	w.secret("the server's own settings", adminSecret)
	for range w.setup.servers {
		w.nodes = append(w.nodes, w.start())
	}
	w.Product = w.makeProduct("Harbour", w.setup.settings...)
	w.Events = w.listen(w.Product)
	return w
}

// Call is one call of the contract, as a method of a client: laptop.ListIdentifiers.
type Call[Req, Res any] func(context.Context, *connect.Request[Req]) (*connect.Response[Res], error)

// Refusal is a call the service refused. Code, Says and Detail are what the caller got. Reason is what only the
// service's log has.
type Refusal struct {
	Code   connect.Code
	Reason refusal.Reason
	Says   string
	Detail proto.Message
}

// Try makes a call and returns its answer or its refusal. It fails no test and may be used on any goroutine. A call
// that ended without an answer, because nobody listened or the time was over, is a refusal with no reason.
//
// The one thing it does fail the test for is a service that wrote its refusal down wrongly: twice for one call, or for
// a reason nobody can look up.
func Try[Req, Res any](w *World, call Call[Req, Res], req *Req) (*Res, *Refusal) {
	traceID := randomHex(16)
	r := connect.NewRequest(req)
	r.Header().Set("X-Request-Id", traceID)
	r.Header().Set("Traceparent", "00-"+traceID+"-"+randomHex(8)+"-01")
	ctx, answered := knowingWhenAnswered(w.T.Context())
	res, err := call(ctx, r)
	if err == nil {
		return res.Msg, nil
	}
	refused := &Refusal{Code: connect.CodeOf(err), Says: err.Error()}
	if answered.Load() {
		refused.Reason = w.Log.reason(traceID)
	}
	var told *connect.Error
	if !errors.As(err, &told) {
		return nil, refused
	}
	refused.Says = told.Message()
	if details := told.Details(); len(details) > 0 {
		refused.Detail, err = details[0].Value()
		if err != nil {
			w.T.Errorf("reading the detail of a refused %T: %v", req, err)
		}
	}
	return nil, refused
}

// randomHex is n random bytes, as an id of a trace has them.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // It never fails: crypto/rand ends the process instead.
	return hex.EncodeToString(b)
}

// Do makes a call that must work, and returns its answer. A refusal fails the test and says its code, its sentence and
// its reason.
func Do[Req, Res any](w *World, call Call[Req, Res], req *Req) *Res {
	w.T.Helper()
	res, refused := Try(w, call, req)
	if refused != nil {
		w.T.Fatalf("%T was refused: %v, %s (%s)%s", req, refused.Code, refused.Says, refused.Reason, refused.lacks())
	}
	return res
}

// Refused makes a call that must be refused with this code and for this reason, and returns the refusal, for what it
// offers next. The caller must be told something, and nothing that is for the log alone.
func Refused[Req, Res any](w *World, call Call[Req, Res], req *Req, code connect.Code, reason refusal.Reason) *Refusal {
	w.T.Helper()
	res, refused := Try(w, call, req)
	if refused == nil {
		w.T.Fatalf("%T must be refused with %v (%s), and was answered: %s", req, code, reason, inWords(res))
	}
	if refused.Code != code || refused.Reason != reason {
		w.T.Errorf("%T was refused with %v (%s), and must be with %v (%s). It says %q", req, refused.Code, refused.Reason, code, reason, refused.Says)
	}
	if refused.Says == "" {
		w.T.Errorf("%T was refused with %v (%s) and no sentence", req, refused.Code, refused.Reason)
	}
	if told := toldTooMuch(refused, inWords(req)); told != "" {
		w.T.Errorf("the refusal of %T tells its caller %q, which they did not send. It says %q", req, told, refused.Says)
	}
	return refused
}

// ofSomebody finds what names one person or thing: an address, a number long enough to be a phone's, or an id.
var ofSomebody = regexp.MustCompile(`[^\s"'<>(),;:]+@[a-z0-9.-]*[a-z0-9]|\+?[0-9]{8,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

// toldTooMuch returns what a refusal's sentence tells beyond what was sent: the reason's code, or a name of somebody
// that the caller did not give. It is empty when there is nothing of the kind.
func toldTooMuch(r *Refusal, sent string) string {
	says, sent := strings.ToLower(r.Says), strings.ToLower(sent)
	says = strings.TrimPrefix(says, "recovery_hold: ") // Older apps look for this one word, so the older calls say it.
	// A reason of one word, such as malformed, is also a word a sentence may use.
	if code := string(r.Reason); strings.Contains(code, "_") && strings.Contains(says, code) {
		return code
	}
	for _, name := range ofSomebody.FindAllString(says, -1) {
		if !strings.Contains(sent, name) {
			return name
		}
	}
	return ""
}

// Steps returns what a refused caller still has to prove: one of each step. It is empty for a refusal that no proof
// would change.
func (r *Refusal) Steps() []*pb.ProofStep {
	switch detail := r.Detail.(type) {
	case *pb.MoreProofNeededDetails:
		return detail.GetSteps()
	case *pb.IdentifierHeldDetails:
		return detail.GetSteps()
	default:
		return nil
	}
}

// lacks says for the log of a journey what a refused caller still has to prove, or nothing.
func (r *Refusal) lacks() string {
	if len(r.Steps()) == 0 {
		return ""
	}
	return fmt.Sprintf(". What it asks for: %s", r.Steps())
}

// Alike says whether two refusals look the same to their callers: code, sentence and detail. It is how a journey finds
// that an answer gives nothing away.
func (r *Refusal) Alike(other *Refusal) bool {
	return r.Code == other.Code && r.Says == other.Says && proto.Equal(r.Detail, other.Detail)
}

// Settle runs the work that is due until none is left: mail and texts to send, events to deliver, apps to tell, places
// that ended, accounts to delete. Work that failed and waits for its next try is not due.
func (w *World) Settle() {
	w.T.Helper()
	var work []func(context.Context) (int, error)
	for _, n := range w.running() {
		work = append(work, n.server.Work)
	}
	settle(w.T, work)
}

// maxRounds is far more than any chain of work has links, such as a mail that causes an event that is delivered.
const maxRounds = 50

// settle goes round the services until a round found nothing to do.
func settle(t testing.TB, work []func(context.Context) (int, error)) {
	t.Helper()
	for range maxRounds {
		done := 0
		for _, do := range work {
			n, err := do(t.Context())
			if err != nil {
				t.Fatalf("doing the work that is due: %v", err)
			}
			done += n
		}
		if done == 0 {
			return
		}
	}
	t.Fatalf("there is still work to do after %d rounds: something makes work for itself", maxRounds)
}

// Pass moves the clock and then runs what has become due.
func (w *World) Pass(d Span) {
	w.Clock.Pass(d)
	w.Settle()
}
