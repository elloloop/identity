//go:build e2e

package ways

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	// outageSoon is how long a few calls take at most that need nothing of what is slow or gone. It says that they do
	// not wait for it, and not how fast the service is, as other tests may run beside this one.
	outageSoon = 5 * time.Second
	// outageAnswers is how long whoever waits for something outside is left waiting at most: the service gives a relay
	// twenty seconds and a provider ten, and the rest is room for a busy machine.
	outageAnswers = 28 * time.Second
	// outageWaits is how long a call lasts at least that waits for something that does not answer.
	outageWaits = time.Second
	// outageRounds is how often others do what they do meanwhile, so that waiting for it cannot be missed by chance.
	outageRounds = 10
)

// outageCases runs every case of an outage in a World of its own.
func outageCases(t *testing.T, cases map[string]func(*testing.T)) {
	t.Helper()
	for name, play := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			play(t)
		})
	}
}

// outageEnd is how one call ended, and after how long.
type outageEnd struct {
	refused *Refusal
	took    time.Duration
}

// outageAsks makes one call on any goroutine.
func outageAsks[Req, Res any](w *World, call Call[Req, Res], req *Req) outageEnd {
	began := time.Now()
	_, refused := Try(w, call, req)
	return outageEnd{refused: refused, took: time.Since(began)}
}

// outageBeside makes n calls that wait for something outside, does something else while they do, and returns how they
// ended. A call that ended at once did not wait, and shows nothing.
func outageBeside(w *World, n int, waits func(i int) outageEnd, meanwhile func()) []outageEnd {
	w.T.Helper()
	type numbered struct {
		i   int
		end outageEnd
	}
	ended := make(chan numbered, n)
	for i := range n {
		go func() { ended <- numbered{i, waits(i)} }()
	}
	meanwhile()
	late := time.After(2 * outageAnswers)
	ends := make([]outageEnd, n)
	for left := n; left > 0; left-- {
		select {
		case one := <-ended:
			ends[one.i] = one.end
			if one.end.took < outageWaits {
				w.T.Errorf("a call that must wait for what does not answer ended after %s: %s", one.end.took, raceWords(one.end.refused))
			}
		case <-late:
			w.T.Fatalf("%d of %d calls still wait after %s", left, n, 2*outageAnswers)
		}
	}
	return ends
}

// outageTold checks that a call was refused for this reason, within the time a caller is left waiting, and that it says
// something.
func outageTold(w *World, what string, end outageEnd, code connect.Code, reason refusal.Reason) {
	w.T.Helper()
	if !raceIs(end.refused, code, reason) {
		w.T.Errorf("%s came to %s, and must be refused with %v (%s)", what, raceWords(end.refused), code, reason)
		return
	}
	if end.refused.Says == "" {
		w.T.Errorf("%s was refused with no sentence", what)
	}
	if end.took > outageAnswers {
		w.T.Errorf("%s was refused after %s, and nobody may wait longer than %s", what, end.took, outageAnswers)
	}
}

// outageGoesOn has the founder of a company sign in with a passkey, renew that session and enter the company, which
// needs nothing from outside and must not wait for it.
func outageGoesOn(w *World, c *Company) {
	w.T.Helper()
	passkey, has := newestKey[*Passkey](c.Founder.Person)
	if !has {
		w.T.Fatalf("the founder of %s has no passkey to sign in with", c.Name)
	}
	began := time.Now()
	d := c.Founder.Person.Device("Phone")
	d.SignIn(passkey)
	d.Renew()
	d.Enter(c)
	if took := time.Since(began); took > outageSoon {
		w.T.Errorf("a sign-in, a renewal and an entry that need nothing from outside took %s, and may take %s", took, outageSoon)
	}
}

// outageNext waits for the next of something that comes by itself.
func outageNext[What any](w *World, name string, from <-chan What) What {
	w.T.Helper()
	var next What
	select {
	case next = <-from:
	case <-time.After(outageAnswers):
		w.T.Fatalf("%s did not come within %s", name, outageAnswers)
	}
	return next
}

// outageWork has one service do the work that is due once, on any goroutine.
func outageWork(w *World, n *Node) error {
	_, err := n.server.Work(w.T.Context())
	return err
}

// outageCodeTo is what the app sends for a code to a name. It is written out here as a key would first read the
// mailbox, and send what waits.
func outageCodeTo(p *Product, name string) *pb.StartProofRequest {
	return &pb.StartProofRequest{
		Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: Typed{Name: name}.Way(), Address: name, Product: p.ID, Language: "en",
	}
}
