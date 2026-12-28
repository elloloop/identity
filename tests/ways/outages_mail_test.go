//go:build e2e

package ways

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/email"
)

// outageRelay stands before the relay of a World. It holds some mail back until it is let go, and tells of what it
// holds and of what the relay took.
type outageRelay struct {
	post  *Post
	holds func(email.Message) bool
	held  chan string
	took  chan string
	free  chan struct{}
}

func newOutageRelay(w *World, holds func(email.Message) bool) *outageRelay {
	const room = 1000 // More than any of these tests sends.
	return &outageRelay{
		post: w.Post, holds: holds, held: make(chan string, room), took: make(chan string, room), free: make(chan struct{}),
	}
}

// before puts it in front of a service that is started.
func (r *outageRelay) before(o *identityserver.Options) { o.EmailTransport = r }

// letGo hands on what is held, and holds nothing more.
func (r *outageRelay) letGo() { close(r.free) }

// Send takes one mail from the service.
func (r *outageRelay) Send(ctx context.Context, m email.Message) error {
	if r.holds(m) {
		r.held <- m.To
		select {
		case <-r.free:
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", email.ErrTransport, ctx.Err())
		}
	}
	if err := r.post.Send(ctx, m); err != nil {
		return err
	}
	r.took <- m.To
	return nil
}

// outageCodesIn is how many letters or texts have a code in them.
func outageCodesIn(letters []Letter) int {
	with := 0
	for _, letter := range letters {
		if len(codesIn(letter.Text)) > 0 {
			with++
		}
	}
	return with
}

// outageCodes has a relay that is slower than anybody waits, one that is slow and still in time, and one that takes
// nothing. Whoever asked for a code is told that it was not sent, and may ask again at once.
func outageCodes(t *testing.T) {
	t.Helper()
	const address = "bob@example.com"
	w := New(t)
	acme := raceAcme(w)
	bob := w.Person(address)
	bob.SignUp()
	w.Pass(time.Minute)

	codes := outageCodesIn(w.Post.To(address))
	tablet := bob.Device("Tablet")
	w.Post.Slow(time.Minute)
	asked := w.Post.Tries()
	ends := outageBeside(w, 1,
		func(int) outageEnd { return outageAsks(w, tablet.StartProof, outageCodeTo(w.Product, address)) },
		func() {
			for range outageRounds {
				outageGoesOn(w, acme)
			}
		})
	w.Post.Slow(0)
	Equal(t, "how often the relay was asked while it was slow", w.Post.Tries()-asked, 1)
	outageTold(w, "a code that a slow relay was given", ends[0], connect.CodeUnavailable, refusal.RelayRefused)
	Equal(t, "how many letters came of a code that was not sent", outageCodesIn(w.Post.To(address))-codes, 0)
	tablet.SignIn(bob.Code(address)) // In the same minute, as none was sent in it.

	w.Pass(time.Minute)
	w.Post.Slow(2 * time.Second)
	if end := outageAsks(w, tablet.StartProof, outageCodeTo(w.Product, address)); end.refused != nil {
		t.Errorf("a code that the relay took two seconds for came to %s", raceWords(end.refused))
	}
	w.Post.Slow(0)
	Equal(t, "how many letters came with a code", outageCodesIn(w.Post.To(address))-codes, 2)

	for _, mood := range []Mood{Failing, Gone} {
		w.Pass(time.Minute)
		w.Post.Is(mood)
		outageTold(w, "a code that the relay did not take", outageAsks(w, tablet.StartProof, outageCodeTo(w.Product, address)),
			connect.CodeUnavailable, refusal.RelayRefused)
		outageGoesOn(w, acme)
		w.Post.Is(Well)
		tablet.SignIn(bob.Code(address))
	}
}

// outageReaders are people who have a passkey and get a letter for each one they add.
type outageReaders struct {
	w       *World
	names   []string
	devices []*Device
	// times are when the news of each round happened, as the letters say it.
	times []string
	// read is how many letters there were before the news that is looked at.
	read int
}

// outageReader is what their addresses begin with.
const outageReader = "reader"

func newOutageReaders(w *World, n int) *outageReaders {
	w.T.Helper()
	r := &outageReaders{w: w, names: raceNames(outageReader, "example.com", n)}
	r.devices = raceSignUps(w, r.names)
	for _, d := range r.devices {
		d.MakePasskey("Laptop")
		d.Recently()
	}
	return r
}

// news makes one letter for each of them, that many times, a minute after another. Nothing is sent yet.
func (r *outageReaders) news(rounds int) {
	r.w.T.Helper()
	r.read, r.times = len(r.w.Post.To("")), nil
	for range rounds {
		r.w.Clock.Pass(time.Minute)
		raceRenewals(r.w, r.devices)
		for _, d := range r.devices {
			d.MakePasskey("Key " + strconv.Itoa(len(r.times)))
		}
		r.times = append(r.times, r.w.Clock.Now().UTC().Format("2 January 2006 at 15:04 UTC"))
	}
}

// came are the times that the letters of each say, in the order they came. Two letters with one id are an error.
func (r *outageReaders) came() map[string][]string {
	r.w.T.Helper()
	r.w.Post.mu.Lock()
	letters := slices.Clone(r.w.Post.taken[r.read:])
	r.w.Post.mu.Unlock()
	times, ids := map[string][]string{}, map[string]bool{}
	for _, letter := range letters {
		if letter.Kind != "way_added" {
			continue
		}
		if ids[letter.ID] {
			r.w.T.Errorf("a letter to %s went twice", letter.To)
		}
		ids[letter.ID] = true
		times[letter.To] = append(times[letter.To], mailHappened([]Letter{letter})...)
	}
	return times
}

// outageNews has a hundred letters wait. A code goes ahead of them, and once the relay works all of them go soon, none
// twice, and each says when it happened.
func outageNews(t *testing.T) {
	t.Helper()
	const people, rounds = 20, 5
	w := New(t)
	readers := newOutageReaders(w, people)
	eve := w.Person("eve@example.com").Device("Phone")
	ahead := func() {
		t.Helper()
		before := w.Post.soFar()
		Do(w, eve.StartProof, outageCodeTo(w.Product, "eve@example.com"))
		Equal(t, "how many letters leave before a code that is waited for has", w.Post.soFar().taken-before.taken, 1)
	}

	// Nobody tried to send them yet, as after a minute in which no service ran. Letters to one mailbox are sent beside
	// each other, so nothing promises their order. Each says when it happened.
	readers.news(rounds)
	ahead()
	for range 3 {
		if err := outageWork(w, w.running()[0]); err != nil {
			t.Fatalf("sending what waited: %v", err)
		}
	}
	came := readers.came()
	for _, name := range readers.names {
		Equal(t, "when the letters to "+name+" say it happened", slices.Sorted(slices.Values(came[name])), readers.times)
	}

	// The relay takes none of them for half an hour, however often it is asked.
	readers.news(rounds)
	w.Post.Is(Failing)
	for range 6 {
		w.Pass(5 * time.Minute)
	}
	Equal(t, "how many letters came from a relay that takes none", len(readers.came()), 0)
	w.Post.Is(Well)
	ahead()
	w.Pass(time.Hour) // The longest that a letter waits for its next try.
	came = readers.came()
	for _, name := range readers.names {
		Equal(t, "when the letters to "+name+" say it happened", slices.Sorted(slices.Values(came[name])), readers.times)
	}
	w.Pass(Day)
	Equal(t, "how many mailboxes got a letter", len(readers.came()), people)
	for name, times := range readers.came() {
		Equal(t, "how many letters "+name+" has a day later", len(times), rounds)
	}
}

// outageMidMessage has the relay stop in the middle of one message that a service hands it. Another service sends the
// rest, and leaves that one alone.
func outageMidMessage(t *testing.T) {
	t.Helper()
	const people = 6
	w := New(t)
	readers := newOutageReaders(w, people)
	readers.news(1)
	first := readers.names[0]
	relay := newOutageRelay(w, func(m email.Message) bool { return m.To == first })
	one, other := raceServer(w, relay.before), raceServer(w, relay.before)

	worked := make(chan error, 1)
	go func() { worked <- outageWork(w, one) }()
	Equal(t, "whose letter hangs", outageNext(w, "the letter that hangs", relay.held), first)
	if err := outageWork(w, other); err != nil {
		t.Errorf("sending beside a service whose relay hangs: %v", err)
	}
	var went []string
	for range people - 1 {
		went = append(went, outageNext(w, "a letter to somebody else", relay.took))
	}
	slices.Sort(went)
	Equal(t, "who has their letter while one hangs", went, readers.names[1:])
	Equal(t, "how often the relay was given the letter that hangs", len(relay.held), 0)

	relay.letGo()
	if err := outageNext(w, "the service whose relay hung", worked); err != nil {
		t.Errorf("sending when the relay goes on: %v", err)
	}
	w.Pass(time.Hour)
	came := readers.came()
	for _, name := range readers.names {
		Equal(t, "what the letters to "+name+" say", came[name], readers.times)
	}
}

// outageOneOfTwo has the relay of one product take nothing while that of another works. The other's mail does not wait
// for the first one's, on the same service.
func outageOneOfTwo(t *testing.T) {
	t.Helper()
	const more = 3
	w := New(t)
	beacon := w.Another("Beacon")
	alice, bob := w.Person("alice@example.com").SignUp(), beacon.Person("bob@example.com").SignUp()
	carol := beacon.Person("carol@example.com").Device("Phone")
	w.Settle()
	relay := newOutageRelay(w, func(m email.Message) bool {
		return w.productOf(Letter{From: m.From, Text: m.Text, HTML: m.HTML}) == w.Product
	})
	raceOnly(w, raceServer(w, func(o *identityserver.Options) {
		relay.before(o)
		o.ByHand = false
	}))

	alice.MakePasskey("Phone")
	Equal(t, "whose letter waits for the relay of the first product", outageNext(w, "the letter that waits", relay.held), "alice@example.com")
	began := time.Now()
	bob.MakePasskey("Phone")
	Equal(t, "whose letter the other product's relay takes", outageNext(w, "the other product's letter", relay.took), "bob@example.com")
	Do(w, carol.StartProof, outageCodeTo(beacon, "carol@example.com"))
	Equal(t, "who has a code of the other product", outageNext(w, "the other product's code", relay.took), "carol@example.com")
	if took := time.Since(began); took > outageSoon {
		t.Errorf("the other product's news and code took %s while the first one's relay hung, and may take %s", took, outageSoon)
	}

	alice.Recently()
	for i := range more {
		alice.MakePasskey("Key " + strconv.Itoa(i))
	}
	relay.letGo()
	for range more + 1 {
		Equal(t, "whose letters go once that relay works", outageNext(w, "a letter that waited", relay.took), "alice@example.com")
	}
	told := map[string]int{}
	for _, letter := range w.Post.To("") {
		if letter.Kind == "way_added" {
			told[letter.To]++
		}
	}
	Equal(t, "how many letters each has", told, map[string]int{"alice@example.com": more + 1, "bob@example.com": 1})
}

// outageTexts has what carries texts hang, fail and be gone. A code by text is refused as one by mail is, and the
// mailbox of the same person is a way that is left.
func outageTexts(t *testing.T) {
	t.Helper()
	const address, number = "bob@example.com", "+447700900123"
	w := New(t)
	acme := raceAcme(w)
	bob := w.Person(address, number)
	laptop := bob.SignUp()
	w.Pass(time.Minute)
	laptop.Add(bob.Code(number))
	texts := outageCodesIn(w.Texts.To(number))

	w.Pass(time.Minute)
	phone, tablet := bob.Device("Phone"), bob.Device("Tablet")
	w.Texts.Is(Hanging)
	ends := outageBeside(w, 1,
		func(int) outageEnd { return outageAsks(w, tablet.StartProof, outageCodeTo(w.Product, number)) },
		func() {
			for range outageRounds {
				outageGoesOn(w, acme)
			}
			phone.SignIn(bob.Code(address))
		})
	outageTold(w, "a text that hangs", ends[0], connect.CodeUnavailable, refusal.RelayRefused)
	w.Texts.Is(Well)
	Equal(t, "how many texts came of a code that was not sent", outageCodesIn(w.Texts.To(number))-texts, 0)
	phone.SignIn(bob.Code(number)) // In the same minute, as none was sent in it.

	for _, mood := range []Mood{Failing, Gone} {
		w.Pass(time.Minute)
		w.Texts.Is(mood)
		outageTold(w, "a text that nobody took", outageAsks(w, phone.StartProof, outageCodeTo(w.Product, number)),
			connect.CodeUnavailable, refusal.RelayRefused)
		phone.SignIn(bob.Code(address))
		w.Texts.Is(Well)
		phone.SignIn(bob.Code(number))
	}
}
