package document

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/netguard"
)

// documentHost is a host on this machine that plays the one of a program. It counts how often it is asked, and how many
// connections are made to it.
type documentHost struct {
	server           *httptest.Server
	answer           atomic.Pointer[http.HandlerFunc]
	asked, connected atomic.Int64
}

// newDocumentHost starts a host that serves nothing yet.
func newDocumentHost(t *testing.T) *documentHost {
	t.Helper()
	h := &documentHost{}
	h.serves(http.NotFound)
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.asked.Add(1)
		(*h.answer.Load())(w, r)
	}))
	h.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	h.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			h.connected.Add(1)
		}
	}
	h.server.StartTLS()
	t.Cleanup(h.server.Close)
	return h
}

// serves has the host answer everything in a way from now on.
func (h *documentHost) serves(answer http.HandlerFunc) { h.answer.Store(&answer) }

// at is an address at the host, by a name that its certificate is good for.
func (h *documentHost) at(t *testing.T, name, path string) Address {
	t.Helper()
	_, port, err := net.SplitHostPort(h.server.Listener.Addr().String())
	require.NoError(t, err)
	address, err := ReadAddress("https://" + name + ":" + port + path)
	require.NoError(t, err)
	return address
}

// client is a guarded client as the service has, that trusts the host's certificate. Its own time limit is far off, so
// that only the one of a fetch can hold.
func (h *documentHost) client(t *testing.T, policy *netguard.Policy, names documentNames) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(h.server.Certificate())
	client := policy.NewDialer(time.Minute).WithResolver(names).HTTPClientTrusting(time.Minute, roots)
	t.Cleanup(client.CloseIdleConnections)
	return client
}

// here is a client that is let through to this machine alone, where each name leads it.
func (h *documentHost) here(t *testing.T) *http.Client {
	t.Helper()
	policy := netguard.NewPolicy([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil)
	return h.client(t, policy, func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} })
}

// documentNames answers what a name leads to.
type documentNames func(host string) []netip.Addr

func (n documentNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return n(host), nil
}

// documentServed answers with a body as a careful host does, good for an hour.
func documentServed(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = w.Write(body) // One that went away is no fault of the host.
	}
}

// documentStatus answers with a status alone.
func documentStatus(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}

// documentHeld answers as answer does, once let is closed or whoever asked has gone.
func documentHeld(let <-chan struct{}, answer http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-let:
			answer(w, r)
		case <-r.Context().Done():
		}
	}
}

// documentDesk is a fetcher with a clock that the test sets, and with what it told of each fetch.
type documentDesk struct {
	*Fetcher
	clock atomic.Int64

	listen  sync.Mutex
	results []string
}

func newDocumentDesk(client *http.Client) *documentDesk {
	d := &documentDesk{}
	d.clock.Store(documentNow)
	d.Fetcher = NewFetcher(client, func() time.Time { return time.UnixMilli(d.clock.Load()) }, func(_ context.Context, result string) {
		d.listen.Lock()
		defer d.listen.Unlock()
		d.results = append(d.results, result)
	})
	return d
}

// heard is what it told so far.
func (d *documentDesk) heard() []string {
	d.listen.Lock()
	defer d.listen.Unlock()
	return slices.Clone(d.results)
}

// documentAsks is a way out that a test writes by hand.
type documentAsks func(r *http.Request) (*http.Response, error)

func (a documentAsks) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// documentCaller is the context of somebody who asks. waits is called when they begin to wait for what another one
// fetches: only then is their context asked for its end.
type documentCaller struct {
	context.Context
	waits func()
}

func (c documentCaller) Done() <-chan struct{} {
	c.waits()
	return c.Context.Done()
}

// documentTogether has so many ask for one address, and closes gathered once all but the one who fetches wait for that
// one. asks is the context of each.
func documentTogether(many int, d *documentDesk, address Address, gathered chan struct{}, asks func(i int) context.Context) ([]Document, []error) {
	documents, errs := make([]Document, many), make([]error, many)
	var waiting atomic.Int64
	waits := func() {
		if waiting.Add(1) == int64(many-1) {
			close(gathered)
		}
	}
	var all sync.WaitGroup
	for i := range many {
		all.Go(func() {
			documents[i], _, errs[i] = d.Document(documentCaller{Context: asks(i), waits: waits}, address)
		})
	}
	all.Wait()
	return documents, errs
}

func TestNewFetcher(t *testing.T) {
	t.Parallel()

	host := newDocumentHost(t)
	host.serves(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "seen", Value: "yes", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		assert.Empty(t, r.Cookies())
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	careless := host.here(t)
	careless.Jar, careless.CheckRedirect = jar, nil
	desk := newDocumentDesk(careless)
	for range 2 {
		_, _, err := desk.get(t.Context(), host.at(t, "notes.example.com", "/client.json").URL)
		require.ErrorIs(t, err, ErrDocument)
	}
	assert.EqualValues(t, 2, host.asked.Load(), "no redirect is followed, whatever the client does by itself")
	assert.Same(t, jar, careless.Jar, "the client that was handed in is as it was")
	assert.Nil(t, careless.CheckRedirect)
}

func TestFetcherDocument(t *testing.T) {
	t.Parallel()

	t.Run("a good one", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address := host.at(t, "notes.example.com", "/client.json")
		body := documentSaying(t, map[string]any{"client_id": address.URL})
		host.serves(documentServed(body))
		desk := newDocumentDesk(host.here(t))
		want, err := Read(body, address)
		require.NoError(t, err)
		for asked := range int64(2) {
			read, goodMs, err := desk.Document(t.Context(), address)
			require.NoError(t, err)
			assert.Equal(t, want, read)
			assert.Equal(t, time.Hour.Milliseconds(), goodMs)
			assert.Equal(t, asked+1, host.asked.Load(), "whoever has it keeps it, and the fetcher does not")
		}
		assert.Equal(t, []string{"good", "good"}, desk.heard())
	})

	t.Run("a wrong one, until it is put right", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address := host.at(t, "notes.example.com", "/client.json")
		host.serves(documentServed(documentSaying(t, nil)))
		desk := newDocumentDesk(host.here(t))
		_, goodMs, err := desk.Document(t.Context(), address)
		require.ErrorIs(t, err, ErrDocument)
		assert.Zero(t, goodMs)

		host.serves(documentServed(documentSaying(t, map[string]any{"client_id": address.URL})))
		desk.clock.Add(badFor.Milliseconds() - 1)
		read, _, again := desk.Document(t.Context(), address)
		assert.Equal(t, err, again, "for a minute it stays what it was")
		assert.Zero(t, read)
		assert.EqualValues(t, 1, host.asked.Load())

		desk.clock.Add(1)
		_, _, err = desk.Document(t.Context(), address)
		require.NoError(t, err)
		assert.EqualValues(t, 2, host.asked.Load())
		assert.Equal(t, []string{"bad", "good"}, desk.heard(), "only a fetch is told of")
		assert.Empty(t, desk.failed)
	})

	t.Run("a host that is down", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		host.server.Close()
		for range 2 {
			_, _, err := desk.Document(t.Context(), address)
			require.ErrorIs(t, err, ErrSilent)
			assert.NotErrorIs(t, err, ErrDocument)
		}
		assert.Equal(t, []string{"silent"}, desk.heard())
	})
}

func TestFetcherKeys(t *testing.T) {
	t.Parallel()

	t.Run("good ones, asked for each time", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		sent := documentSet(t, documentPublic(t, "p256", "a"), documentPublic(t, "rsa", "b"))
		host.serves(documentServed(sent))
		desk := newDocumentDesk(host.here(t))
		address, keysAt := host.at(t, "notes.example.com", "/client.json"), host.at(t, "notes.example.com", "/keys.json")
		for range 2 {
			keys, err := desk.Keys(t.Context(), address, keysAt.URL)
			require.NoError(t, err)
			assert.JSONEq(t, string(sent), string(keys))
		}
		other := documentSet(t, documentPublic(t, "other", "c"))
		host.serves(documentServed(other))
		keys, err := desk.Keys(t.Context(), address, keysAt.URL)
		require.NoError(t, err)
		assert.JSONEq(t, string(other), string(keys), "a key that is taken back holds no longer")
		assert.EqualValues(t, 3, host.asked.Load())
	})

	t.Run("an address elsewhere", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		host.serves(documentServed(documentSet(t, documentPublic(t, "p256", "a"))))
		desk := newDocumentDesk(host.here(t))
		address := host.at(t, "notes.example.com", "/client.json")
		keysAt := host.at(t, "notes.example.com", "/keys.json").URL
		for says, url := range map[string]string{
			"another host":      host.at(t, "beta.example.com", "/keys.json").URL,
			"a name below it":   host.at(t, "keys.notes.example.com", "/keys.json").URL,
			"the name above it": host.at(t, "example.com", "/keys.json").URL,
			"in capitals":       strings.Replace(keysAt, "notes", "NOTES", 1),
			"not https":         strings.Replace(keysAt, "https", "http", 1),
			"with a user":       strings.Replace(keysAt, "notes", "alice@notes", 1),
			"with a question":   keysAt + "?a=1",
			"nothing":           "",
		} {
			keys, err := desk.Keys(t.Context(), address, url)
			require.ErrorIs(t, err, ErrDocument, says)
			assert.Nil(t, keys, says)
			assert.NotContains(t, err.Error(), "example", says)
		}
		assert.Zero(t, host.asked.Load())
		assert.Zero(t, host.connected.Load())
		assert.Empty(t, desk.heard())
	})

	t.Run("none", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		host.serves(documentServed(documentSaying(t, map[string]any{"client_id": address.URL})))
		for range 2 {
			keys, err := desk.Keys(t.Context(), address, address.URL)
			require.ErrorIs(t, err, ErrDocument)
			assert.Nil(t, keys)
		}
		assert.EqualValues(t, 1, host.asked.Load())
		other := host.at(t, "notes.example.com", "/other.json")
		_, err := desk.Keys(t.Context(), other, address.URL)
		require.ErrorIs(t, err, ErrDocument)
		_, _, err = desk.Document(t.Context(), address)
		require.NoError(t, err, "whoever names a document for its keys takes it from nobody")
	})

	t.Run("a host that is down", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		host.server.Close()
		_, err := desk.Keys(t.Context(), address, host.at(t, "notes.example.com", "/keys.json").URL)
		require.ErrorIs(t, err, ErrSilent)
	})
}

func TestFetcherOnce(t *testing.T) {
	t.Parallel()

	t.Run("fifty at the same moment", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		body, gathered := documentSaying(t, map[string]any{"client_id": address.URL}), make(chan struct{})
		host.serves(documentHeld(gathered, documentServed(body)))
		want, err := Read(body, address)
		require.NoError(t, err)
		documents, errs := documentTogether(50, desk, address, gathered, func(int) context.Context { return t.Context() })
		for i := range documents {
			require.NoError(t, errs[i])
			assert.Equal(t, want, documents[i])
		}
		assert.EqualValues(t, 1, host.asked.Load())
		assert.Equal(t, []string{"good"}, desk.heard())
		assert.Empty(t, desk.underWay)
	})

	t.Run("whoever was first goes away", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		body, called, let := documentSaying(t, map[string]any{"client_id": address.URL}), make(chan struct{}), make(chan struct{})
		held := documentHeld(let, documentServed(body))
		host.serves(func(w http.ResponseWriter, r *http.Request) {
			close(called)
			held(w, r)
		})
		first, goes := context.WithCancel(t.Context())
		var one sync.WaitGroup
		one.Go(func() { _, _, _ = desk.Document(first, address) }) // Nobody is there to hear what comes of it.
		<-called
		second := documentCaller{Context: t.Context(), waits: func() {
			goes()
			close(let)
		}}
		_, _, err := desk.Document(second, address)
		require.NoError(t, err)
		one.Wait()
		assert.EqualValues(t, 1, host.asked.Load())
	})

	t.Run("one who waits goes away", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		address, desk := host.at(t, "notes.example.com", "/client.json"), newDocumentDesk(host.here(t))
		body, called, let := documentSaying(t, map[string]any{"client_id": address.URL}), make(chan struct{}), make(chan struct{})
		held := documentHeld(let, documentServed(body))
		host.serves(func(w http.ResponseWriter, r *http.Request) {
			close(called)
			held(w, r)
		})
		var first error
		var one sync.WaitGroup
		one.Go(func() { _, _, first = desk.Document(t.Context(), address) })
		<-called
		waiting, goes := context.WithCancel(t.Context())
		_, _, err := desk.Document(documentCaller{Context: waiting, waits: goes}, address)
		require.ErrorIs(t, err, ErrSilent)
		require.ErrorIs(t, err, context.Canceled, "it is they who gave up, and not the host")
		close(let)
		one.Wait()
		require.NoError(t, first)
		assert.Empty(t, desk.failed, "their going is no failure of the host")
	})

	t.Run("a failure counts for a minute", func(t *testing.T) {
		t.Parallel()
		asked := 0
		desk := newDocumentDesk(&http.Client{Transport: documentAsks(func(*http.Request) (*http.Response, error) {
			asked++
			return nil, errors.New("nobody there")
		})})
		for _, step := range []struct {
			later time.Duration
			asked int
		}{{0, 1}, {0, 1}, {badFor - time.Millisecond, 1}, {time.Millisecond, 2}, {badFor - time.Millisecond, 2}, {time.Millisecond, 3}} {
			desk.clock.Add(step.later.Milliseconds())
			_, _, err := desk.once(t.Context(), errand{program: documentAt})
			require.ErrorIs(t, err, ErrSilent)
			assert.Equal(t, step.asked, asked)
		}
	})

	t.Run("no more than ten thousand are remembered", func(t *testing.T) {
		t.Parallel()
		desk := newDocumentDesk(&http.Client{Transport: documentAsks(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("nobody there")
		})})
		numbered := func(i int) errand {
			return errand{program: Address{URL: "https://notes.example.com/" + strconv.Itoa(i), Host: "notes.example.com"}}
		}
		fails := func(from, to int) {
			for i := from; i < to; i++ {
				_, _, err := desk.once(t.Context(), numbered(i))
				require.ErrorIs(t, err, ErrSilent)
			}
		}
		const early = 10
		fails(0, early)
		desk.clock.Add(badFor.Milliseconds() / 2)
		fails(early, mostRemembered+1)
		assert.Len(t, desk.failed, mostRemembered, "one of them had to go")
		assert.Contains(t, desk.failed, numbered(mostRemembered), "and not the newest")

		desk.clock.Add(badFor.Milliseconds() / 2)
		before := maps.Clone(desk.failed)
		fails(mostRemembered+1, mostRemembered+2)
		assert.Contains(t, desk.failed, numbered(mostRemembered+1))
		for what, was := range before {
			ranOut := !desk.now().Before(was.until)
			_, kept := desk.failed[what]
			require.NotEqual(t, ranOut, kept, "those that ran out go first, and then no other has to")
		}
	})

	t.Run("what breaks down leaves nobody waiting", func(t *testing.T) {
		t.Parallel()
		called, let := make(chan struct{}), make(chan struct{})
		desk := newDocumentDesk(&http.Client{Transport: documentAsks(func(*http.Request) (*http.Response, error) {
			close(called)
			<-let
			panic("a fault")
		})})
		var one sync.WaitGroup
		one.Go(func() {
			assert.Panics(t, func() { _, _, _ = desk.once(t.Context(), errand{program: documentAt}) })
		})
		<-called
		waiting := documentCaller{Context: t.Context(), waits: func() { close(let) }}
		_, _, err := desk.once(waiting, errand{program: documentAt})
		require.ErrorIs(t, err, ErrSilent)
		one.Wait()
		assert.Empty(t, desk.underWay)
		_, _, err = desk.once(t.Context(), errand{program: documentAt})
		require.ErrorIs(t, err, ErrSilent, "and it is not tried again at once")
	})

	t.Run("nothing of who asks goes along", func(t *testing.T) {
		t.Parallel()
		type person struct{}
		desk := newDocumentDesk(&http.Client{Transport: documentAsks(func(r *http.Request) (*http.Response, error) {
			assert.Nil(t, r.Context().Value(person{}))
			ends, limited := r.Context().Deadline()
			assert.True(t, limited)
			assert.LessOrEqual(t, time.Until(ends), fetchIn)
			return nil, errors.New("nobody there")
		})})
		_, _, err := desk.once(context.WithValue(t.Context(), person{}, "alice@acme.example"), errand{program: documentAt})
		require.ErrorIs(t, err, ErrSilent)
		assert.Len(t, desk.heard(), 1)
	})
}

func TestFetcherGet(t *testing.T) {
	t.Parallel()

	whole := []byte(`{"client_id":"https://notes.example.com/client.json"}`)
	full := []byte(`"` + strings.Repeat("a", mostBytes-2) + `"`)
	served := func(status int, kind string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Content-Type"] = []string{kind}
			w.WriteHeader(status)
			_, _ = w.Write(body) // One that went away is no fault of the host.
		}
	}
	for says, tc := range map[string]struct {
		answer http.HandlerFunc
		body   []byte
		wrong  error
	}{
		"200":                      {served(http.StatusOK, "application/json", whole), whole, nil},
		"200 with an alphabet":     {served(http.StatusOK, "Application/JSON; charset=utf-8", whole), whole, nil},
		"200 with a kind of JSON":  {served(http.StatusOK, "application/client+json", whole), whole, nil},
		"200 with 64 KiB":          {served(http.StatusOK, "application/json", full), full, nil},
		"200 with nothing":         {served(http.StatusOK, "application/json", nil), []byte{}, nil},
		"200 with a byte too many": {served(http.StatusOK, "application/json", append(slices.Clone(full), ' ')), nil, ErrDocument},
		"200 with a page":          {served(http.StatusOK, "text/html", whole), nil, ErrDocument},
		"200 with a text":          {served(http.StatusOK, "text/plain", whole), nil, ErrDocument},
		"200 with something near":  {served(http.StatusOK, "application/jsonp", whole), nil, ErrDocument},
		"200 with no kind":         {served(http.StatusOK, "", whole), nil, ErrDocument},
		"201":                      {served(http.StatusCreated, "application/json", whole), nil, ErrDocument},
		"204":                      {documentStatus(http.StatusNoContent), nil, ErrDocument},
		"206":                      {served(http.StatusPartialContent, "application/json", whole), nil, ErrDocument},
		"301":                      {http.RedirectHandler("/elsewhere", http.StatusMovedPermanently).ServeHTTP, nil, ErrDocument},
		"304":                      {documentStatus(http.StatusNotModified), nil, ErrDocument},
		"307":                      {http.RedirectHandler("/elsewhere", http.StatusTemporaryRedirect).ServeHTTP, nil, ErrDocument},
		"401":                      {served(http.StatusUnauthorized, "application/json", whole), nil, ErrDocument},
		"404":                      {served(http.StatusNotFound, "application/json", whole), nil, ErrDocument},
		"429":                      {served(http.StatusTooManyRequests, "application/json", whole), nil, ErrSilent},
		"500":                      {served(http.StatusInternalServerError, "application/json", whole), nil, ErrSilent},
		"503":                      {served(http.StatusServiceUnavailable, "text/html", whole), nil, ErrSilent},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			host := newDocumentHost(t)
			host.serves(tc.answer)
			address := host.at(t, "notes.example.com", "/client.json").URL
			body, good, err := newDocumentDesk(host.here(t)).get(t.Context(), address)
			assert.EqualValues(t, 1, host.asked.Load())
			if tc.wrong == nil {
				require.NoError(t, err)
				assert.Equal(t, tc.body, body)
				assert.Equal(t, goodLeast, good)
				return
			}
			require.ErrorIs(t, err, tc.wrong)
			assert.Nil(t, body)
			assert.Zero(t, good)
			assert.NotContains(t, err.Error(), "example")
		})
	}

	t.Run("compressed", func(t *testing.T) {
		t.Parallel()
		for _, coding := range []string{"gzip", "br", "identity, gzip"} {
			host := newDocumentHost(t)
			host.serves(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", coding)
				zip := gzip.NewWriter(w)
				_, _ = zip.Write(whole) // One that went away is no fault of the host.
				_ = zip.Close()
			})
			_, _, err := newDocumentDesk(host.here(t)).get(t.Context(), host.at(t, "notes.example.com", "/client.json").URL)
			require.ErrorIs(t, err, ErrDocument, coding)
		}
	})

	for says, begins := range map[string]string{"a body that never ends": `{"client_id":`, "a host that says nothing": ""} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			host := newDocumentHost(t)
			host.serves(func(w http.ResponseWriter, r *http.Request) {
				if begins != "" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, begins) // One that went away is no fault of the host.
					_ = http.NewResponseController(w).Flush()
				}
				<-r.Context().Done()
			})
			short, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer stop()
			_, _, err := newDocumentDesk(host.here(t)).get(short, host.at(t, "notes.example.com", "/client.json").URL)
			require.EqualError(t, err, ErrSilent.Error())
			require.ErrorIs(t, short.Err(), context.DeadlineExceeded)
		})
	}

	t.Run("an address inside the network", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		inside := host.client(t, nil, func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} })
		_, _, err := newDocumentDesk(inside).get(t.Context(), host.at(t, "notes.example.com", "/client.json").URL)
		require.EqualError(t, err, ErrSilent.Error())
		assert.Zero(t, host.connected.Load())
	})

	t.Run("an address nobody can ask at", func(t *testing.T) {
		t.Parallel()
		_, _, err := newDocumentDesk(&http.Client{}).get(t.Context(), "https://notes.example.com:beta/")
		require.ErrorIs(t, err, ErrDocument)
		assert.NotContains(t, err.Error(), "beta")
	})

	t.Run("what the host sees", func(t *testing.T) {
		t.Parallel()
		host := newDocumentHost(t)
		host.serves(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/client.json", r.RequestURI)
			assert.ElementsMatch(t, []string{"Accept", "Accept-Encoding", "User-Agent"}, slices.Collect(maps.Keys(r.Header)))
			assert.Equal(t, "application/json", r.Header.Get("Accept"))
			assert.Equal(t, "identity", r.Header.Get("Accept-Encoding"))
			sent, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Empty(t, sent)
			documentServed(whole)(w, r)
		})
		_, good, err := newDocumentDesk(host.here(t)).get(t.Context(), host.at(t, "notes.example.com", "/client.json").URL)
		require.NoError(t, err)
		assert.Equal(t, time.Hour, good)
	})
}

func TestGoodFor(t *testing.T) {
	t.Parallel()

	for says, tc := range map[string]struct {
		cache []string
		age   string
		good  time.Duration
	}{
		"nothing":                      {nil, "", goodLeast},
		"something else":               {[]string{"public, immutable"}, "", goodLeast},
		"an hour":                      {[]string{"max-age=3600"}, "", time.Hour},
		"an hour among other words":    {[]string{"public,  Max-Age=3600 , immutable"}, "", time.Hour},
		"an hour in quotes":            {[]string{`max-age="3600"`}, "", time.Hour},
		"a second":                     {[]string{"max-age=1"}, "", goodLeast},
		"no time at all":               {[]string{"max-age=0"}, "", goodLeast},
		"a year":                       {[]string{"max-age=31536000"}, "", goodMost},
		"a year, and a day old":        {[]string{"max-age=31536000"}, "86400", goodMost},
		"longer than any":              {[]string{"max-age=2147483647"}, "", goodMost},
		"not to be kept":               {[]string{"no-store"}, "", goodLeast},
		"to be asked for":              {[]string{"max-age=3600, no-cache"}, "", goodLeast},
		"not to be kept, in the other": {[]string{"max-age=3600", "No-Store"}, "", goodLeast},
		"two headers":                  {[]string{"public", "max-age=7200"}, "", 2 * time.Hour},
		"two times":                    {[]string{"max-age=7200", "max-age=3600"}, "", time.Hour},
		"two times, one of them none":  {[]string{"max-age=0, max-age=7200"}, "", goodLeast},
		"for shared caches alone":      {[]string{"s-maxage=3600"}, "", goodLeast},
		"a number that is none":        {[]string{"max-age=soon"}, "", goodLeast},
		"a number below nothing":       {[]string{"max-age=-3600"}, "", goodLeast},
		"a number beyond all":          {[]string{"max-age=" + strings.Repeat("9", 40)}, "", goodLeast},
		"no number":                    {[]string{"max-age"}, "", goodLeast},
		"half an hour old":             {[]string{"max-age=3600"}, "1800", 30 * time.Minute},
		"older than it may be":         {[]string{"max-age=3600"}, "7200", goodLeast},
		"an age that is none":          {[]string{"max-age=3600"}, "old", time.Hour},
		"an age below nothing":         {[]string{"max-age=3600"}, "-86400", time.Hour},
	} {
		header := http.Header{"Expires": {"Thu, 01 Jan 2099 00:00:00 GMT"}, "Cache-Control": tc.cache}
		if tc.age != "" {
			header.Set("Age", tc.age)
		}
		assert.Equal(t, tc.good, goodFor(header), says)
	}
	assert.Equal(t, goodLeast, goodFor(nil), "no header")
}
