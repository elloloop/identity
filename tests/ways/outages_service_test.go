//go:build e2e

package ways

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/pkg/email"
)

// outageAway ends every service of a World and leaves nobody to answer. back starts a new one, as a deployment does.
func outageAway(w *World) (back func()) {
	w.T.Helper()
	for _, n := range w.running() {
		n.end()
	}
	return func() {
		w.T.Helper()
		raceOnly(w, w.start())
	}
}

// outageUnanswered says whether a call got no answer at all, as when nobody listens.
func outageUnanswered(refused *Refusal) bool {
	return refused != nil && refused.Code == connect.CodeUnavailable && refused.Reason == ""
}

// outageAlone are people at a company, whom the service leaves alone. Each has a token for the company, an app that
// renews by itself, and a tool behind a gate.
type outageAlone struct {
	w       *World
	acme    *Company
	devices []*Device
	visits  []*Visit
	inNotes []*Inside
	inTool  []*Inside
	// keys are what a service of the product checks tokens with. It has them from before.
	keys publishedKeys
	// since is when all of it was opened, and passed how long the token and the app sessions last from there.
	since       time.Time
	tokens, app time.Duration
}

func newOutageAlone(w *World, people int) *outageAlone {
	w.T.Helper()
	o := &outageAlone{w: w, acme: raceAcme(w), tokens: 5 * time.Minute}
	admin := o.acme.Admin()
	notes, tool := admin.AddApp("Notes", pb.AppKind_APP_KIND_OIDC, Untold), admin.AddApp("Dashboards", pb.AppKind_APP_KIND_GATE)
	o.devices = raceSignUps(w, raceNames("sam", "acme.example", people))
	raceJoins(w, o.acme, o.devices)
	o.since = w.Clock.Now()
	o.visits = raceEntries(w, o.acme, o.devices)
	o.inNotes, o.inTool = raceOpens(w, notes, o.devices), raceOpens(w, tool, o.devices)
	o.keys, o.app = w.Product.published(), tool.known.Load().lasts
	for _, in := range o.inTool[1:] { // The gate never asked about the first one, and goes by what it was told as they came.
		Equal(w.T, "the answer of the tool to somebody inside", appStatus(in), http.StatusOK)
	}
	return o
}

// goOn checks what each of them can do with nobody to ask, so long after they opened it all.
func (o *outageAlone) goOn(after time.Duration) {
	w := o.w
	w.T.Helper()
	at := " " + after.String() + " after they came"
	for i, d := range o.devices {
		_, err := w.Product.read(o.visits[i].Access, o.keys)
		Equal(w.T, "that a service of the product takes the token of number "+strconv.Itoa(i)+at, err == nil, after < o.tokens)
		Equal(w.T, "that the tool shows its page to number "+strconv.Itoa(i)+at, appStatus(o.inTool[i]) == http.StatusOK, after < o.app)

		end := outageAsks(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		if !outageUnanswered(end.refused) {
			w.T.Errorf("a renewal with nobody to ask came to %s", raceWords(end.refused))
		}
		if got, err := o.inNotes[i].renews(o.inNotes[i].Renews); err == nil {
			w.T.Errorf("an app renewed with nobody to ask and was told %q", got.Error)
		}
	}
}

// outageServiceGone takes the whole service away for a while. Whoever is inside stays inside as long as what they hold
// is good, and when it is back everybody goes on without signing in.
func outageServiceGone(gone time.Duration) func(*testing.T) {
	return func(t *testing.T) {
		t.Helper()
		w := New(t)
		o := newOutageAlone(w, 3)
		back := outageAway(w)
		for _, after := range []time.Duration{
			time.Second, time.Minute, o.tokens - 30*time.Second, o.tokens + 30*time.Second, o.app - time.Minute, o.app + time.Minute,
		} {
			if after <= gone {
				w.Clock.Pass(o.since.Add(after).Sub(w.Clock.Now()))
				o.goOn(after)
			}
		}
		w.Clock.Pass(o.since.Add(gone).Sub(w.Clock.Now()))
		back()
		w.Settle()

		raceRenewals(w, o.devices)
		for i, visit := range raceEntries(w, o.acme, o.devices) {
			Equal(t, "that the new token of number "+strconv.Itoa(i)+" is good for the company", w.Product.WouldServe(visit.Access, o.acme.ID), true)
		}
		w.Clock.Pass(time.Minute) // The gate does not ask again in the very moment it got no answer.
		open := gone+time.Minute < o.app
		for i, d := range o.devices {
			Equal(t, "that the notes renew for number "+strconv.Itoa(i), o.inNotes[i].Renewed() == "", open)
			Equal(t, "that the tool shows its page to number "+strconv.Itoa(i), appStatus(o.inTool[i]) == http.StatusOK, open)
			if !open { // The time of the tool's own session is over, and whoever comes back signs in.
				o.inTool[i] = d.Open(o.inTool[i].App, d.Person.Code(d.Person.Names[0]))
				Equal(t, "the answer of the tool to somebody who came back", appStatus(o.inTool[i]), http.StatusOK)
			}
		}

		// The gate asks again and no longer goes by what it had.
		Do(w, o.acme.Admin().RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: o.acme.ID, UserId: o.devices[0].Person.ID})
		w.Pass(time.Minute)
		if appStatus(o.inTool[0]) == http.StatusOK {
			t.Error("the tool shows its page to somebody whose place ended after the service came back")
		}
		Equal(t, "the answer of the tool to somebody whose place did not end", appStatus(o.inTool[1]), http.StatusOK)
	}
}

// outageRepeats makes a call as an app does: one that got no answer is made once more.
func outageRepeats[Req, Res any](w *World, call Call[Req, Res], req *Req) (res *Res, repeated bool) {
	w.T.Helper()
	res, refused := Try(w, call, req)
	if refused == nil {
		return res, false
	}
	if !outageUnanswered(refused) {
		w.T.Fatalf("%T came to %s while another service answers", req, raceWords(refused))
	}
	return Do(w, call, req), true
}

// outageTaken are the letters to a name so far, without having the service do what is due.
func outageTaken(w *World, name string) []Letter {
	w.Post.mu.Lock()
	defer w.Post.mu.Unlock()
	return lettersTo(w.Post.taken, name)
}

// outageOneServerGone ends one of two services while people renew, and nothing takes it out of the turn: every other
// call goes to nobody. Repeated once it is answered, and no session ends.
func outageOneServerGone(t *testing.T) {
	t.Helper()
	const people, again = 20, 20 * time.Millisecond
	w := New(t, Servers(2))
	acme := raceAcme(w)
	names := raceNames("sam", "acme.example", people)
	devices := raceSignUps(w, names)
	raceJoins(w, acme, devices)

	over, ended := make(chan struct{}), make(chan [2]int, people)
	for _, d := range devices {
		go func() { ended <- outageRenews(d, again, over) }()
	}
	w.running()[0].end()
	close(over)
	for range devices {
		outageNext(w, "the end of somebody's renewals", ended)
	}

	w.Clock.Pass(codeEvery)
	calls, repeats := 0, 0
	counts := func(repeated bool) {
		calls++
		if repeated {
			repeats++
		}
	}
	for i, d := range devices {
		renewed, repeated := outageRepeats(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		counts(repeated)
		entered, repeated := outageRepeats(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: renewed.GetRefreshToken(), TenantId: acme.ID})
		counts(repeated)
		raceHolds(i, d, renewed.GetAccessToken(), entered.GetRefreshToken())

		phone := d.Person.Device("Phone")
		sent := len(outageTaken(w, names[i]))
		asked, repeated := outageRepeats(w, phone.StartProof, outageCodeTo(w.Product, names[i]))
		counts(repeated)
		letters := outageTaken(w, names[i])
		if codes := outageCodesIn(letters[sent:]); codes != 1 {
			t.Fatalf("%d codes came to %s of one that was asked for", codes, names[i])
		}
		answer, repeated := outageRepeats(w, phone.FinishProof, &pb.FinishProofRequest{
			ProofId: asked.GetProofId(), Answer: &pb.FinishProofRequest_Code{Code: letters[len(letters)-1].Code(w)},
		})
		counts(repeated)
		if answer.GetSignedIn().GetRefreshToken() == "" {
			t.Errorf("signing in with one of two services led to %s", ledTo(answer))
		}
	}
	t.Logf("%d of %d calls were repeated while one of two services was gone", repeats, calls)
	if repeats == 0 {
		t.Error("no call went to the service that is gone, so nothing was shown")
	}
	raceOnly(w, w.running()[1])
	w.Settle()
	outageOnce(w)
}

// outageEverybodyBack has everybody renew in the second after the service is back. All of it succeeds.
func outageEverybodyBack(t *testing.T) {
	t.Helper()
	const people = 300
	w := New(t, Servers(2), raceRoom())
	devices := raceSignUps(w, raceNames("reader", "example.com", people))
	back := outageAway(w)
	w.Clock.Pass(time.Minute)
	Equal(t, "that a renewal with nobody to ask gets no answer",
		outageUnanswered(raceOneCall(w, devices[0].RefreshToken, &pb.RefreshTokenRequest{RefreshToken: devices[0].Refresh})), true)
	back()
	numbers := Crowd{w: w, Rate: people, For: time.Second, AtMost: people}.Do(func(_ context.Context, i int) *Refusal {
		d := devices[i]
		answer, refused := Try(w, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		if refused == nil {
			d.Access, d.Refresh = answer.GetAccessToken(), answer.GetRefreshToken()
		}
		return refused
	})
	t.Logf("everybody renews in the second after the service is back: %s", numbers)
	Equal(t, "how many renewals did not work", numbers.Refused+numbers.Failed, 0)
	if numbers.Max > outageAnswers {
		t.Errorf("a renewal took %s when everybody was back, and nobody may wait longer than %s", numbers.Max, outageAnswers)
	}
	raceRenewals(w, devices)
	raceNothingBroke(w)
	raceForgets(w)
}

// outageStoppedAsItSends ends a service that has a letter on its way. That letter goes, the service ends in time, and
// another one sends the rest: every letter and every event goes once.
func outageStoppedAsItSends(t *testing.T) {
	t.Helper()
	const people = 6
	w := New(t)
	readers := newOutageReaders(w, people)
	readers.news(2)
	stays := w.running()
	relay := newOutageRelay(w, func(email.Message) bool { return true })
	stops := raceServer(w, relay.before)
	worked, ended := make(chan error, 1), make(chan struct{})
	go func() { worked <- outageWork(w, stops) }()
	outageNext(w, "the letter that is on its way", relay.held)
	go func() {
		defer close(ended)
		stops.end()
	}()
	require.Eventually(t, func() bool {
		var dialer net.Dialer
		conn, err := dialer.DialContext(t.Context(), "tcp", stops.http.Listener.Addr().String())
		if err != nil {
			return true
		}
		return conn.Close() != nil
	}, outageAnswers, outageLook, "a service that ends still takes calls")
	relay.letGo()
	outageNext(w, "the end of the service that had a letter on its way", ended)
	if err := outageNext(w, "the end of what it was sending", worked); err != nil {
		t.Logf("the service that ended says of the work it left: %v", err)
	}

	raceOnly(w, stays...)
	w.Pass(time.Hour)
	came := readers.came()
	for _, name := range readers.names {
		Equal(t, "when the letters to "+name+" say it happened", slices.Sorted(slices.Values(came[name])), readers.times)
	}
	outageOnce(w)
}
