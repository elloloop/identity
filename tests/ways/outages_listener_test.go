//go:build e2e

package ways

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
)

const (
	// outageLook is how often a test looks for what comes by itself.
	outageLook = 20 * time.Millisecond
	// outageHealed is longer than the longest wait between two tries for a listener or an app that answers again.
	outageHealed = 15 * time.Minute
	// outageEventsPath is where every listener of these tests takes events, and outageCame and outageLeft are two of them.
	outageEventsPath = "/events"
	outageCame       = "member.joined"
	outageLeft       = "member.removed"
)

// outageListener subscribes one more listener to every event of the product, and returns the id of its subscription.
func outageListener(w *World, name string) (*Listener, string) {
	w.T.Helper()
	p := w.Product
	l := &Listener{w: w, product: p}
	l.host = w.Outside.Serve(name+".example", l)
	made := Do(w, p.signedInOwner().CreateProjectWebhookSubscription, &pb.CreateProjectWebhookSubscriptionRequest{
		ProjectId: p.ID, Url: l.host.URL + outageEventsPath,
	})
	w.secret("what signs the events for "+name, made.GetSigningSecret())
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secret = made.GetSigningSecret()
	return l, made.GetSubscription().GetSubscriptionId()
}

// outageEars is a company some people work at, and what hears of a place that ends there: two listeners of the
// product's and two apps of the company's. One of each stops listening. The others are the World's own listener and
// notes.
type outageEars struct {
	w            *World
	acme         *Company
	deaf         *Listener
	subscription string
	wiki, notes  *App // The wiki is the one that stops.
	staff        []*Device
	inWiki       []*Inside
	inNotes      []*Inside
}

func newOutageEars(w *World, people int) *outageEars {
	w.T.Helper()
	o := &outageEars{w: w}
	o.deaf, o.subscription = outageListener(w, "archive")
	o.acme, o.wiki = raceWithWiki(w)
	o.notes = o.acme.Admin().AddApp("Notes", pb.AppKind_APP_KIND_OIDC, ToEveryone("Reader"))
	o.staff, o.inWiki = raceAtWork(o.acme, o.wiki, raceNames("sam", "acme.example", people))
	o.inNotes = raceOpens(w, o.notes, o.staff)
	w.Settle()
	return o
}

// silent is since when the owner of an app reads that it takes no word, or 0.
func (o *outageEars) silent(a *App) int64 {
	o.w.T.Helper()
	listed := Do(o.w, o.acme.Admin().ListTenantApps, &pb.ListTenantAppsRequest{TenantId: o.acme.ID}).GetClients()
	at := slices.IndexFunc(listed, func(one *pb.OIDCClient) bool { return one.GetClientId() == a.Client.GetClientId() })
	if at < 0 {
		o.w.T.Fatalf("the company does not list %s", a.name())
	}
	return listed[at].GetStatus().GetTellingFailsSinceMs()
}

// both sets how the listener and the app that stop listening behave.
func (o *outageEars) both(mood Mood) {
	o.deaf.host.Is(mood)
	o.wiki.Server.Is(mood)
}

// ends ends the place of number i.
func (o *outageEars) ends(i int) {
	o.w.T.Helper()
	o.endsOf(o.staff[i], o.inWiki[i], o.inNotes[i])
}

// endsOf ends somebody's place, and checks that it is ended from that moment, whoever has heard of it.
func (o *outageEars) endsOf(d *Device, inside ...*Inside) {
	w := o.w
	w.T.Helper()
	admin := o.acme.Admin()
	began := time.Now()
	Do(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: o.acme.ID, UserId: d.Person.ID})
	if refused := raceOneCall(w, d.RefreshToken, d.entering(o.acme)); refused == nil {
		w.T.Errorf("%s enters after their place ended", d.Person.Names[0])
	}
	for _, in := range inside {
		Equal(w.T, "that "+d.Person.Names[0]+" is inside "+in.App.name(), appIsIn(in), false)
	}
	if took := time.Since(began); took > outageSoon {
		w.T.Errorf("ending a place and looking at it took %s, and may take %s", took, outageSoon)
	}
}

// outageTries are the requests that told a listener of an event of one type about somebody.
func outageTries(l *Listener, kind string, who *Person) []identity.Event {
	l.w.T.Helper()
	var tries []identity.Event
	for _, r := range l.host.Asked(outageEventsPath) {
		var event identity.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			l.w.T.Errorf("a listener was sent an event it cannot read: %v", err)
			continue
		}
		if event.Type == kind && event.UserID == who.ID {
			tries = append(tries, event)
		}
	}
	return tries
}

// outageGrows checks that something was tried again and again with waits that grow, and never as rarely as every two
// hours.
func outageGrows(t *testing.T, what string, at []time.Time) {
	t.Helper()
	const fewest = 5
	if len(at) < fewest {
		t.Fatalf("%s was tried %d times in an hour, and has to be tried at least %d times", what, len(at), fewest)
	}
	waits := make([]time.Duration, len(at)-1)
	for i := range waits {
		waits[i] = at[i+1].Sub(at[i])
	}
	for i := 1; i < len(waits); i++ {
		if waits[i] < waits[i-1] {
			t.Errorf("%s was tried again after %v, and a wait may not be shorter than the one before", what, waits)
			break
		}
	}
	if first, last := waits[0], waits[len(waits)-1]; last < 10*first || last > 2*time.Hour {
		t.Errorf("%s was tried again after %v, and the waits have to grow", what, waits)
	}
}

// outageEarsFail has one of two listeners and one of two apps answer with an error for an hour. The others hear at
// once. The two are tried again, and when they are back they hear all of it, in order and once.
func outageEarsFail(t *testing.T) {
	t.Helper()
	w := New(t)
	o := newOutageEars(w, 3)
	first := o.staff[0].Person
	o.both(Failing)

	heardAt := map[string][]time.Time{}
	looks := func() {
		for what, tries := range map[string]int{
			"the listener that fails": len(outageTries(o.deaf, outageLeft, first)),
			"the app that fails":      raceNotices(o.inWiki[0]),
		} {
			if tries > len(heardAt[what]) {
				heardAt[what] = append(heardAt[what], w.Clock.Now())
			}
		}
	}
	others := func(n int) {
		t.Helper()
		Equal(t, "how many ends the other listener heard of", len(w.Events.Heard(outageLeft)), n)
		appHeardOf(t, o.notes, o.inNotes[:n]...)
	}
	o.ends(0)
	others(1)
	looks()
	since := w.Clock.Now()
	for w.Clock.Now().Sub(since) < 2*time.Minute {
		w.Pass(time.Second)
		looks()
	}
	for minute := 2; minute < 60; minute++ {
		switch minute {
		case 20:
			o.ends(1)
			others(2)
		case 40:
			o.ends(2)
			others(3)
		}
		w.Pass(time.Minute)
		looks()
	}
	for what, at := range heardAt {
		outageGrows(t, what, at)
	}
	Equal(t, "since when the owner reads that the wiki takes no word", o.silent(o.wiki), since.UnixMilli())
	Equal(t, "since when the owner reads that the notes take no word", o.silent(o.notes), int64(0))
	Equal(t, "what the listener that fails has taken", len(o.deaf.Heard(outageLeft)), 0)

	o.both(Well)
	w.Pass(outageHealed)
	appHeardOf(t, o.wiki, o.inWiki...)
	Equal(t, "since when the owner reads that the wiki takes no word, once it took them", o.silent(o.wiki), int64(0))
	Equal(t, "what the listener heard of people who came", o.deaf.Heard(outageCame), w.Events.Heard(outageCame))
	heard := o.deaf.Heard(outageLeft)
	Equal(t, "what the listener heard of people who left", heard, w.Events.Heard(outageLeft))
	var order, left []string
	for _, event := range heard {
		order = append(order, event.UserID)
	}
	for _, d := range o.staff {
		left = append(left, d.Person.ID)
		tries := outageTries(o.deaf, outageLeft, d.Person)
		for _, again := range tries {
			Equal(t, "what the listener was told when it was told again", again, tries[0])
		}
	}
	Equal(t, "the order in which people left, as the listener reads it", order, left)

	// Both have taken everything, so neither is told again.
	told, asked := raceNotices(o.inWiki[0]), len(o.deaf.host.Asked(outageEventsPath))
	w.Pass(Day)
	Equal(t, "how often the wiki was told of somebody who left, a day later", raceNotices(o.inWiki[0]), told)
	Equal(t, "how many requests the listener got, a day later", len(o.deaf.host.Asked(outageEventsPath)), asked)
}

// outageEarsHang has one of two listeners and one of two apps take each call and never answer it. The service does its
// work by itself here, as whether the others wait for the two shows only then.
func outageEarsHang(t *testing.T) {
	t.Helper()
	w := New(t)
	o := newOutageEars(w, 2)
	byHand := w.running()
	byItself := raceServer(w, func(options *identityserver.Options) { options.ByHand = false })
	raceOnly(w, byItself)
	o.both(Hanging)
	for i, d := range o.staff {
		who := d.Person
		o.ends(i)
		began := time.Now()
		require.Eventually(t, func() bool {
			return len(outageTries(w.Events, outageLeft, who)) == 1 && raceNotices(o.inNotes[i]) == 1
		}, outageAnswers, outageLook, "another listener and another app have to hear of an end while two do not answer")
		t.Logf("the others heard of the end of place %d after %s", i+1, time.Since(began).Round(time.Millisecond))
		if took := time.Since(began); took > 3*outageSoon {
			t.Errorf("the others heard after %s, and may not wait for one that does not answer", took)
		}
	}
	require.Eventually(t, func() bool {
		return len(outageTries(o.deaf, outageLeft, o.staff[0].Person)) > 0 && raceNotices(o.inWiki[0]) > 0
	}, outageAnswers, outageLook, "the two that do not answer were never called")

	o.both(Well)
	byItself.end() // What it has begun it finishes, and nothing is on its way any more.
	raceOnly(w, byHand...)
	w.Pass(outageHealed)
	appHeardOf(t, o.wiki, o.inWiki...)
	appHeardOf(t, o.notes, o.inNotes...)
	Equal(t, "since when the owner reads that the wiki takes no word, once it took them", o.silent(o.wiki), int64(0))
	Equal(t, "what the listener heard once it answered", o.deaf.Heard(outageLeft), w.Events.Heard(outageLeft))
	Equal(t, "how many ends that were", len(o.deaf.Heard(outageLeft)), len(o.staff))
}

// outageEarsForGood has both fail for longer than a day. The app is given up, which its owner reads. What waits for the
// listener waits on, as what it does not hear is lost to the product for good.
func outageEarsForGood(t *testing.T) {
	t.Helper()
	w := New(t)
	o := newOutageEars(w, 1)
	o.both(Gone)
	o.ends(0)
	w.Settle()
	since := w.Clock.Now()
	givenUp := func() int { return w.Log.Count("app never told", "client_id", o.wiki.Client.GetClientId()) }

	w.Pass(Day - time.Hour)
	Equal(t, "words that were given up within a day", givenUp(), 0)
	w.Pass(2 * time.Hour)
	Equal(t, "words that were given up after a day", givenUp(), 1)
	Equal(t, "since when the owner reads that the app takes no word", o.silent(o.wiki), since.UnixMilli())
	Equal(t, "that somebody is still inside the app that never heard", appIsIn(o.inWiki[0]), false)

	o.both(Well)
	w.Pass(Day)
	appHeardOf(t, o.wiki)
	Equal(t, "what the listener heard after two days", o.deaf.Heard(outageLeft), w.Events.Heard(outageLeft))

	// The app is told of whoever leaves from then on.
	bob := raceBob(o.acme)
	inWiki := bob.Open(o.wiki)
	o.endsOf(bob, inWiki)
	appHeardOf(t, o.wiki, inWiki)
	Equal(t, "since when the owner reads that the app takes no word, once it took one", o.silent(o.wiki), int64(0))
	Equal(t, "how many ends the listener heard of", len(o.deaf.Heard(outageLeft)), 2)
}

// outageEarsRemoved removes a listener for which something waits. It hears neither that nor what comes later.
func outageEarsRemoved(t *testing.T) {
	t.Helper()
	w := New(t)
	o := newOutageEars(w, 2)
	waits := "delivered_at_ms = 0 AND subscription_id = '" + strings.ReplaceAll(o.subscription, "'", "''") + "'"
	o.both(Failing)
	o.ends(0)
	w.Settle()
	if n := w.Database.Kept("event_deliveries", waits); n == 0 {
		t.Fatal("nothing waits for the listener that fails")
	}
	Do(w, w.Product.signedInOwner().DeleteProjectWebhookSubscription, &pb.DeleteProjectWebhookSubscriptionRequest{
		ProjectId: w.Product.ID, SubscriptionId: o.subscription,
	})
	asked := len(o.deaf.host.Asked(outageEventsPath))
	o.both(Well)
	w.Pass(outageHealed)
	o.ends(1)
	w.Pass(outageHealed)
	Equal(t, "how many requests a listener got after it was removed", len(o.deaf.host.Asked(outageEventsPath))-asked, 0)
	Equal(t, "how much still waits for it", w.Database.Kept("event_deliveries", waits), 0)
	Equal(t, "how many ends the listener that stays heard of", len(w.Events.Heard(outageLeft)), 2)
	appHeardOf(t, o.wiki, o.inWiki...)
}
