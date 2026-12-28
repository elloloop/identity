//go:build e2e

package ways

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
)

// outageProvider is the provider that has the trouble. It signs its tokens, so its keys can be out of reach alone.
const outageProvider = "google"

// outageFront stands before what a server outside answers, and has some of its paths answer in another way.
type outageFront struct {
	behind  http.Handler
	mu      sync.Mutex
	instead map[string]http.HandlerFunc
}

func newOutageFront(s *Server) *outageFront {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := &outageFront{behind: s.handler, instead: map[string]http.HandlerFunc{}}
	s.handler = f
	return f
}

// at has a path answer in another way from now on, or as before where there is none.
func (f *outageFront) at(path string, answers http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instead[path] = answers
}

func (f *outageFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	instead := f.instead[r.URL.Path]
	f.mu.Unlock()
	if instead != nil {
		instead(w, r)
		return
	}
	f.behind.ServeHTTP(w, r)
}

// outageDrips begins to answer at once and never comes to an end: a byte a second, until the caller has had enough.
func outageDrips(w http.ResponseWriter, r *http.Request) {
	seconds := time.NewTicker(time.Second)
	defer seconds.Stop()
	control := http.NewResponseController(w)
	for {
		if _, err := w.Write([]byte(" ")); err != nil {
			return // The caller left.
		}
		if err := control.Flush(); err != nil {
			return
		}
		select {
		case <-seconds.C:
		case <-r.Context().Done():
			return
		}
	}
}

// outageFails answers with an error of the server's own.
func outageFails(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "this server is broken", http.StatusInternalServerError)
}

// outageUnnamed takes the name of a server outside away, as a zone that was lost does, and returns what puts it back.
func outageUnnamed(w *World, name string) (named func()) {
	o := w.Outside
	o.mu.Lock()
	defer o.mu.Unlock()
	server := o.hosts[name]
	delete(o.hosts, name)
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.hosts[name] = server
	}
}

// outageForged starts one more service, which finds another server under the name of one outside: its certificate says
// that name, and is signed by somebody the service does not trust.
func outageForged(w *World, name string) *Node {
	w.T.Helper()
	stranger, err := newAuthority()
	if err != nil {
		w.T.Fatalf("making the certificates of a stranger: %v", err)
	}
	o := w.Outside
	o.mu.Lock()
	server, root := o.hosts[name], o.root
	o.root = stranger
	o.hosts[name] = o.open(name, Well)
	o.root = root
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.hosts[name] = server
	}()
	return raceServer(w, func(*identityserver.Options) {})
}

// outageOldTransactions is how many transactions of this World's database have been open for more than a second. A call
// that waits for something outside must have none, or a few of them would hold every connection.
func outageOldTransactions(w *World) int {
	w.T.Helper()
	open := 0
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		const old = `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND xact_start < clock_timestamp() - interval '1 second'`
		if err := conn.QueryRow(ctx, old).Scan(&open); err != nil {
			return fmt.Errorf("counting old transactions: %w", err)
		}
		return nil
	})
	return open
}

// outageBroken has the provider break in every way it can just as Bob comes back from it. He is told that it does not
// answer, has his other ways, and what he came back with still holds when it does.
func outageBroken(t *testing.T) {
	t.Helper()
	const address = "bob@example.com"
	w := New(t)
	acme := raceAcme(w)
	google := w.Provider(outageProvider)
	front := newOutageFront(google.Server)
	bob, account := w.Person(address), google.Account(address)
	laptop := bob.Device("Laptop")
	laptop.SignUp(account)
	laptop.Add(bob.Code(address))
	host, nodes := providerHost(outageProvider), w.running()
	forged := outageForged(w, host)

	for _, trouble := range []struct {
		what   string
		begins func() (ends func())
		// waits is whether the service cannot tell at once.
		waits bool
	}{
		{"a provider that never answers", func() func() {
			google.Server.Is(Hanging)
			return func() { google.Server.Is(Well) }
		}, true},
		{"a provider that answers a byte a second", func() func() {
			front.at(tokenPath, outageDrips)
			return func() { front.at(tokenPath, nil) }
		}, true},
		{"a provider whose name is nowhere", func() func() { return outageUnnamed(w, host) }, false},
		{"a provider with a stranger's certificate", func() func() {
			raceOnly(w, forged)
			return func() { raceOnly(w, nodes...) }
		}, false},
	} {
		w.Pass(time.Minute) // A mailbox gets one code a minute.
		phone := bob.Device("Phone")
		sent := phone.Begin(account, pb.ProofUse_PROOF_USE_SIGN_IN).answering(nil)
		meanwhile := func() {
			for range outageRounds {
				outageGoesOn(w, acme)
			}
			if ways := signInWays(phone, address); !slices.Contains(ways, pb.Way_WAY_EMAIL_CODE) {
				t.Errorf("beside %s Bob must be offered a code, and is offered %v", trouble.what, ways)
			}
			bob.Device("Tablet").SignIn(bob.Code(address))
		}
		finishes := func(int) outageEnd { return outageAsks(w, phone.FinishProof, sent) }

		ends := trouble.begins()
		var end outageEnd
		if trouble.waits {
			end = outageBeside(w, 1, finishes, meanwhile)[0]
		} else {
			end = finishes(0)
			meanwhile()
		}
		ends()
		outageTold(w, "coming back from "+trouble.what, end, connect.CodeUnavailable, refusal.ProviderUnreachable)
		if Do(w, phone.FinishProof, sent).GetSignedIn().GetUser().GetId() != bob.ID {
			t.Errorf("after %s, what Bob came back with must sign Bob in", trouble.what)
		}
	}
}

// outageKeysGone has only the address of the provider's keys fail. A service that has read them goes on with them, and
// one that has not cannot tell whose the answer is, until they are there again.
func outageKeysGone(t *testing.T) {
	t.Helper()
	w := New(t)
	google := w.Provider(outageProvider)
	front := newOutageFront(google.Server)
	bob, carol := google.Account("bob@example.com"), google.Account("carol@example.com")
	w.Person("bob@example.com").Device("Phone").SignUp(bob)

	front.at(keysPath, outageFails)
	reader := w.Person("carol@example.com")
	reader.Device("Phone").SignUp(carol)
	w.Restart()
	tablet := reader.Device("Tablet")
	tablet.CannotSignIn(connect.CodeUnavailable, refusal.ProviderUnreachable, carol)
	front.at(keysPath, nil)
	tablet.SignIn(carol)
}

// outageCrowdAtProvider has two hundred people come back from a provider that hangs, on one service with ten
// connections to its database. Nobody else waits for them, and every one of them comes in when it answers again.
func outageCrowdAtProvider(t *testing.T) {
	t.Helper()
	const people = 200
	w := New(t)
	acme := raceAcme(w)
	google := w.Provider(outageProvider)
	names := raceNames("reader", "example.com", people)
	devices, sent := make([]*Device, people), make([]*pb.FinishProofRequest, people)
	for i, name := range names {
		devices[i] = w.Person(name).Device("Phone")
		sent[i] = devices[i].Begin(google.Account(name), pb.ProofUse_PROOF_USE_SIGN_IN).answering([]Finishing{MakingAnAccount})
	}

	google.Server.Is(Hanging)
	ends := outageBeside(w, people,
		func(i int) outageEnd { return outageAsks(w, devices[i].FinishProof, sent[i]) },
		func() {
			for range outageRounds {
				outageGoesOn(w, acme)
			}
			Equal(t, "how many calls wait for the provider with a transaction open", outageOldTransactions(w), 0)
		})
	google.Server.Is(Well)
	for _, end := range ends {
		outageTold(w, "one of a crowd that comes back from a provider that hangs", end, connect.CodeUnavailable, refusal.ProviderUnreachable)
	}
	answers := raceDo(w, people,
		func(i int) Call[pb.FinishProofRequest, pb.FinishProofResponse] { return devices[i].FinishProof },
		func(i int) *pb.FinishProofRequest { return sent[i] })
	for i, answer := range answers {
		if !answer.GetSignedIn().GetNewAccount() {
			t.Errorf("%s comes back again when the provider answers, and that led to %s", names[i], ledTo(answer))
		}
	}
}

// outageCompanysOwn has the sign-in of one company hang. Who comes by it is told, and everybody else goes on: also into
// that company, whose rule takes other ways too.
func outageCompanysOwn(t *testing.T) {
	t.Helper()
	const address = "bob@acme.example"
	w := New(t)
	acme := raceAcme(w)
	beta := w.Company("Beta", w.Person("dana@beta.example"), "beta.example")
	bob := w.Person(address)
	laptop := bob.SignUp()
	laptop.Join(acme)
	idp := acme.Admin().OwnSignIn(false)
	proof := laptop.Begin(idp.Account(address), pb.ProofUse_PROOF_USE_SESSION)
	sent := proof.answering(nil)

	idp.Server.Is(Hanging)
	ends := outageBeside(w, 1,
		func(int) outageEnd { return outageAsks(w, laptop.FinishProof, sent) },
		func() {
			for range outageRounds {
				outageGoesOn(w, acme)
				outageGoesOn(w, beta)
			}
		})
	idp.Server.Is(Well)
	outageTold(w, "coming back from a company's sign-in that hangs", ends[0], connect.CodeUnavailable, refusal.ConnectionBroken)
	if answer := Do(w, laptop.FinishProof, sent); answer.GetProved() == nil {
		t.Errorf("what Bob came back with is a proof when the company's sign-in answers, and led to %s", ledTo(answer))
	}
	laptop.Renew()
	laptop.Enter(acme)
}
