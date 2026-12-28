//go:build e2e || load

package ways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

// worldSays answers every request with one text.
func worldSays(text string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) })
}

// worldGuard is the client the service calls outside with: it finds names at finds, and reaches and trusts what o says.
func worldGuard(t *testing.T, o *Outside, finds netguard.Resolver) *http.Client {
	t.Helper()
	policy, err := netguard.NewPolicy(nil, nil).Allowing(o.Allowed)
	require.NoError(t, err)
	const enough = time.Minute
	return policy.NewDialer(enough).WithResolver(finds).HTTPClientTrusting(enough, o.Roots)
}

// worldGet asks for an address and returns the answer's status and body.
func worldGet(ctx context.Context, client *http.Client, address string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	return res.StatusCode, string(body), err
}

func TestServersOutsideAreTrustedAndNoOthers(t *testing.T) {
	t.Parallel()
	o, elsewhere := newOutside(t), newOutside(t)
	acme := o.Serve("IdP.acme.example", worldSays("acme"))
	beta := elsewhere.Serve("idp.beta.example", worldSays("beta"))
	onThisMachine := httptest.NewServer(worldSays("this machine"))
	t.Cleanup(onThisMachine.Close)

	t.Run("one of the World", func(t *testing.T) {
		t.Parallel()
		status, body, err := worldGet(t.Context(), worldGuard(t, o, o), acme.URL+"/")
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, "acme", body)
		assert.True(t, strings.HasPrefix(acme.URL, "https://idp.acme.example:"), "a server is called by its name: %s", acme.URL)
	})
	t.Run("a certificate of somebody else's", func(t *testing.T) {
		t.Parallel()
		_, _, err := worldGet(t.Context(), worldGuard(t, o, elsewhere), beta.URL+"/")
		var unknown x509.UnknownAuthorityError
		require.ErrorAs(t, err, &unknown)
		assert.Empty(t, beta.Asked("/"), "nothing is asked of a server that is not trusted")
	})
	t.Run("the usual address of this machine", func(t *testing.T) {
		t.Parallel()
		_, _, err := worldGet(t.Context(), worldGuard(t, o, o), onThisMachine.URL)
		require.ErrorIs(t, err, netguard.ErrBlocked)
	})
	t.Run("a name nobody opened", func(t *testing.T) {
		t.Parallel()
		_, _, err := worldGet(t.Context(), worldGuard(t, o, o), "https://nobody.example/")
		var asked *net.DNSError
		require.ErrorAs(t, err, &asked)
		assert.True(t, asked.IsNotFound)
	})
}

func TestProvidersAreThereOnceTheyAreServed(t *testing.T) {
	t.Parallel()
	o := newOutside(t)
	client := worldGuard(t, o, o)
	keys := o.providers().Google.Keys

	_, _, err := worldGet(t.Context(), client, keys)
	require.Error(t, err, "nobody is at Google before a journey says so")

	google := o.Serve(providerHost("google"), worldSays("the keys"))
	assert.Equal(t, google.URL+keysPath, keys, "the service was told where it is before it was there")
	_, body, err := worldGet(t.Context(), client, keys)
	require.NoError(t, err)
	assert.Equal(t, "the keys", body)
	assert.Len(t, google.Asked(keysPath), 1, "who came before was sent away unheard")
}

func TestAServerOutsideHasMoods(t *testing.T) {
	t.Parallel()
	o := newOutside(t)
	client := worldGuard(t, o, o)
	tests := map[string]struct {
		mood  Mood
		check func(t *testing.T, status int, body string, err error)
		// heard is how many of the two requests the server got.
		heard int
	}{
		"well": {Well, func(t *testing.T, status int, body string, err error) {
			t.Helper()
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, status)
			assert.Equal(t, "here", body)
		}, 2},
		"failing": {Failing, func(t *testing.T, status int, _ string, err error) {
			t.Helper()
			require.NoError(t, err)
			assert.Equal(t, http.StatusInternalServerError, status)
		}, 2},
		"gone": {Gone, func(t *testing.T, _ int, _ string, err error) {
			t.Helper()
			require.Error(t, err)
			assert.NotErrorIs(t, err, context.DeadlineExceeded, "who is not there does not keep a caller waiting")
		}, 1},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := o.Serve(name+".example", worldSays("here"))
			h.Is(test.mood)
			status, body, err := worldGet(t.Context(), client, h.URL+"/")
			test.check(t, status, body, err)

			h.Is(Well)
			status, _, err = worldGet(t.Context(), client, h.URL+"/")
			require.NoError(t, err, "a server that is well again answers")
			assert.Equal(t, http.StatusOK, status)
			assert.Len(t, h.Asked("/"), test.heard)
		})
	}
}

func TestANameIsServedOnce(t *testing.T) {
	t.Parallel()
	o, served := newOutside(t), false
	own := failing(t, func(own *worldT) {
		o.t = own
		o.Serve("idp.acme.example", worldSays("one"))
		o.Serve("IDP.acme.example", worldSays("another"))
		served = true
	})
	assert.Contains(t, own.told(), "two servers are opened as idp.acme.example")
	assert.False(t, served, "a journey ends where its servers are not what it says")
}

func TestAMoodChangeLetsWaitingCallsGo(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		then func(h *Server, leave func())
		// answer is what the caller got, or empty where the call was cut off or the caller left.
		answer string
		cut    any
	}{
		"to well":           {then: func(h *Server, _ func()) { h.Is(Well) }, answer: "here"},
		"to failing":        {then: func(h *Server, _ func()) { h.Is(Failing) }, answer: "this server is broken\n"},
		"to gone":           {then: func(h *Server, _ func()) { h.Is(Gone) }, cut: http.ErrAbortHandler},
		"the caller leaves": {then: func(_ *Server, leave func()) { leave() }},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := &Server{changed: newBell(), mood: Hanging, handler: worldSays("here")}
				ctx, leave := context.WithCancel(t.Context())
				defer leave()
				answer := httptest.NewRecorder()
				ended := make(chan any, 1)
				go func() {
					defer func() { ended <- recover() }()
					h.ServeHTTP(answer, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
				}()

				synctest.Wait()
				h.Is(Hanging)
				synctest.Wait()
				assert.Empty(t, ended, "a server that hangs says nothing")
				require.Len(t, h.Asked("/"), 1, "it was asked all the same")

				test.then(h, leave)
				assert.Equal(t, test.cut, <-ended)
				assert.Equal(t, test.answer, answer.Body.String())
			})
		})
	}
}

func TestAskedKeepsEveryRequest(t *testing.T) {
	t.Parallel()
	var read []string
	h := &Server{changed: newBell(), handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		read = append(read, string(body))
	})}
	assert.Empty(t, h.Asked("/token"), "nobody came")

	for _, sent := range []struct{ path, body string }{{"/token", "code=1"}, {"/keys", ""}, {"/token", "code=2"}} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, sent.path+"?of="+sent.body, strings.NewReader(sent.body))
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	assert.Equal(t, []string{"code=1", "", "code=2"}, read, "whoever answers reads the body too")
	assert.Len(t, h.Asked("/keys"), 1)
	assert.Empty(t, h.Asked("/authorize"), "a path nobody asked for")

	for range 2 {
		asked := h.Asked("/token")
		require.Len(t, asked, 2)
		for i, want := range []string{"code=1", "code=2"} {
			body, err := io.ReadAll(asked[i].Body)
			require.NoError(t, err)
			assert.Equal(t, want, string(body), "the body is there for each who looks")
			again, err := asked[i].GetBody()
			require.NoError(t, err)
			body, err = io.ReadAll(again)
			require.NoError(t, err)
			assert.Equal(t, want, string(body), "and once more for one who read it")
			assert.Equal(t, want, asked[i].URL.Query().Get("of"))
		}
	}
}

func TestPublishReplacesTheRecords(t *testing.T) {
	t.Parallel()
	d := newDNS()
	records := []string{"one", "two"}
	steps := []struct {
		says    string
		publish string
		records []string
		want    []string
	}{
		{"a new name", "acme.example", records, []string{"one", "two"}},
		{"records in place of others", "acme.example", []string{"three"}, []string{"three"}},
		{"capitals and a last dot", "ACME.example.", []string{"four"}, []string{"four"}},
		{"a name beside it", "beta.example", []string{"five"}, []string{"four"}},
		{"no records", "acme.example", nil, nil},
	}
	for _, step := range steps {
		d.Publish(step.publish, step.records...)
		for _, name := range []string{"acme.example", "Acme.Example."} {
			got, err := d.LookupTXT(t.Context(), name)
			if step.want == nil {
				assert.Error(t, err, step.says)
				continue
			}
			require.NoError(t, err, step.says)
			assert.Equal(t, step.want, got, step.says)
		}
	}

	d.Publish("acme.example", records...)
	records[0] = "changed"
	got, err := d.LookupTXT(t.Context(), "acme.example")
	require.NoError(t, err)
	got[1] = "changed"
	got, err = d.LookupTXT(t.Context(), "acme.example")
	require.NoError(t, err)
	assert.Equal(t, []string{"one", "two"}, got, "what is published is changed by Publish alone")
}

func TestLookupTellsNoRecordsFromNoAnswer(t *testing.T) {
	t.Parallel()
	d := newDNS()
	d.Publish("acme.example", "one")

	_, err := d.LookupTXT(t.Context(), "beta.example")
	var none *net.DNSError
	require.ErrorAs(t, err, &none)
	assert.True(t, none.IsNotFound)
	assert.False(t, none.IsTemporary)

	d.Down(true)
	for _, name := range []string{"acme.example", "beta.example"} {
		_, err := d.LookupTXT(t.Context(), name)
		var down *net.DNSError
		require.ErrorAs(t, err, &down, name)
		assert.False(t, down.IsNotFound, "%s: nobody knows whether it is there", name)
		assert.True(t, down.IsTemporary, name)
	}

	d.Down(false)
	records, err := d.LookupTXT(t.Context(), "acme.example")
	require.NoError(t, err)
	assert.Equal(t, []string{"one"}, records, "nothing is lost while it is down")
}

const (
	worldProject = "0195e6a2-8c1f-7d3e-9b4a-2f6c8d0e1a35"
	worldSigns   = "what the listener was given to check with"
)

// worldEvent is an event as it is sent.
func worldEvent(t *testing.T, event identity.Event) string {
	t.Helper()
	body, err := json.Marshal(event)
	require.NoError(t, err)
	return string(body)
}

// worldSignature is what a body is signed with, as whoever listens computes it from the contract.
func worldSignature(secret, body string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestAListenerHearsSignedEvents(t *testing.T) {
	t.Parallel()
	joined := worldEvent(t, identity.Event{ID: "1", Type: "member.joined", ProjectID: worldProject})
	left := worldEvent(t, identity.Event{ID: "2", Type: "member.removed", ProjectID: worldProject})
	type sent struct{ body, signature string }
	signed := func(body string) sent { return sent{body, worldSignature(worldSigns, body)} }
	tests := map[string]struct {
		sent     []sent
		statuses []int
		heard    []string
		twice    int
		wrong    string
	}{
		"signed":                     {[]sent{signed(joined), signed(left)}, []int{200, 200}, []string{"1", "2"}, 0, ""},
		"not signed":                 {[]sent{{joined, ""}}, []int{401}, nil, 0, ""},
		"signed with another secret": {[]sent{{joined, worldSignature("another", joined)}}, []int{401}, nil, 0, ""},
		"signed for another body":    {[]sent{{joined, worldSignature(worldSigns, left)}}, []int{401}, nil, 0, ""},
		"the same twice":             {[]sent{signed(joined), signed(joined)}, []int{200, 200}, []string{"1"}, 1, ""},
		"no JSON":                    {[]sent{signed("hello")}, []int{400}, nil, 0, "sent an event it cannot read"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var l *Listener
			own := failing(t, func(own *worldT) {
				l = &Listener{w: &World{T: own}, secret: worldSigns}
				for i, s := range test.sent {
					r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/events", strings.NewReader(s.body))
					r.Header.Set(events.SignatureHeader, s.signature)
					answer := httptest.NewRecorder()
					l.ServeHTTP(answer, r)
					assert.Equal(t, test.statuses[i], answer.Code, "event %d", i+1)
				}
			})
			var heard []string
			for _, d := range l.heard {
				heard = append(heard, d.ID)
			}
			assert.Equal(t, test.heard, heard)
			assert.Equal(t, test.twice, l.twice)
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
		})
	}
}

func TestHeardSettlesFirst(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	alice.SignUp()

	made := w.Events.Heard(string(events.EventUserCreated))
	require.Len(t, made, 1, "an event that waited is heard")
	assert.Equal(t, alice.ID, made[0].UserID)
	assert.Equal(t, w.Product.ID, made[0].ProjectID)
	assert.Empty(t, w.Events.Heard("domain.verified"), "nothing of the kind happened")

	all := w.Events.Heard("")
	assert.Contains(t, all, made[0], "every kind is heard where none is named")
	for i := 1; i < len(all); i++ {
		assert.LessOrEqual(t, all[i-1].AtMs, all[i].AtMs, "events are in the order they were written")
	}
}

func TestAnEventIsOneTheListenerMayHear(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		event identity.Event
		body  string
		wrong string
		names bool
	}{
		"of its product":          {event: identity.Event{Type: "member.joined", ProjectID: worldProject}},
		"from before":             {event: identity.Event{Type: "user.created", ProjectID: worldProject}},
		"of another product":      {event: identity.Event{Type: "member.joined", ProjectID: "beta"}, wrong: "an event of another product"},
		"of no product":           {event: identity.Event{Type: "member.joined"}, wrong: "an event of another product"},
		"of a type nobody listed": {event: identity.Event{Type: "member.sneezed", ProjectID: worldProject}, wrong: "no type anybody could subscribe to"},
		"with an address":         {event: identity.Event{Type: "address.given", ProjectID: worldProject, Address: "alice@acme.example"}, names: true},
		"with an address in a field it does not know": {
			event: identity.Event{Type: "member.joined", ProjectID: worldProject}, body: `{"by":"alice@acme.example"}`, names: true,
		},
		"about a domain": {event: identity.Event{Type: "domain.verified", ProjectID: worldProject, Address: "acme.example"}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := delivered{test.event, test.body}
			assert.Equal(t, test.wrong, d.wrongFor(worldProject))
			assert.Equal(t, test.names, d.namesSomebody())
		})
	}
}

func TestAWorldHasALoopbackOfItsOwn(t *testing.T) {
	t.Parallel()
	own := ownLoopback(t)
	assert.True(t, own.IsLoopback())
	assert.NotEqual(t, netip.MustParseAddr("127.0.0.1"), own, "allowing it must not allow what else listens here")
	for _, allowed := range newOutside(t).Allowed {
		assert.True(t, allowed.IsSingleIP(), "one address is allowed, and no network: %s", allowed)
	}
}

func TestABellWakesEverybodyWhoWaits(t *testing.T) {
	t.Parallel()
	b := newBell()
	one, another := b.next(), b.next()
	b.ring()
	<-one
	<-another
	select {
	case <-b.next():
		t.Error("who asks after it rang waits for the next time")
	default:
	}
	b.ring()
	assert.NotPanics(t, b.ring, "it may ring with nobody there")
}

var errWorldBroken = errors.New("the caller broke off")

// worldBroken is a body whose sender leaves in the middle of it.
type worldBroken struct{}

func (worldBroken) Read([]byte) (int, error) { return 0, errWorldBroken }

func TestACallThatBreaksOffIsNotKept(t *testing.T) {
	t.Parallel()
	h := &Server{changed: newBell(), handler: worldSays("here")}
	answer := httptest.NewRecorder()
	h.ServeHTTP(answer, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", worldBroken{}))
	assert.Empty(t, h.Asked("/token"))
	assert.Empty(t, answer.Body.String())
}
