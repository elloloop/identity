package document

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The bounds of a fetch.
const (
	mostBytes = 64 << 10
	fetchIn   = 5 * time.Second
	// A good document counts for as long as its host says, but not shorter than goodLeast nor longer than goodMost.
	goodLeast = 5 * time.Minute
	goodMost  = 24 * time.Hour
	// badFor is how long a failure is remembered, so that nobody has this service call an address over and over.
	badFor = time.Minute
	// mostRemembered is how many failures are kept in memory.
	mostRemembered = 10_000
)

// Fetcher reads documents and keys from the hosts of programs.
type Fetcher struct {
	client *http.Client
	now    func() time.Time
	// told counts each fetch by what came of it: "good", "silent" or "bad".
	told func(ctx context.Context, result string)

	mu sync.Mutex
	// failed is what failed lately, with what came of it and until when that counts.
	failed map[errand]failure
	// underWay are the fetches that somebody waits for. Whoever asks for the same thing meanwhile waits for that one.
	underWay map[errand]*fetch
}

// errand is one thing to fetch: the document at a program's address, or the keys that it names an address for.
//
// It has the program's address in both cases. Programs may share a host, and one that names the document of another for
// its keys would otherwise have that other one remembered as a failure.
type errand struct {
	program Address
	keysAt  string
}

// address is where to ask.
func (e errand) address() string {
	if e.keysAt != "" {
		return e.keysAt
	}
	return e.program.URL
}

// judge refuses what was served where it is not what was asked for.
func (e errand) judge(body []byte) error {
	if e.keysAt != "" {
		_, err := ReadKeys(body)
		return err
	}
	_, err := Read(body, e.program)
	return err
}

// failure is one that is remembered.
type failure struct {
	err   error
	until time.Time
}

// fetch is one under way. done is closed once the rest is set.
type fetch struct {
	done chan struct{}
	body []byte
	good time.Duration
	err  error
}

// NewFetcher returns a Fetcher. client must refuse addresses inside the host's own network. Whatever it does otherwise,
// no redirect is followed for a program, and no cookie is kept or sent.
func NewFetcher(client *http.Client, now func() time.Time, told func(ctx context.Context, result string)) *Fetcher {
	asks := *client
	asks.Jar = nil
	asks.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Fetcher{client: &asks, now: now, told: told, failed: map[errand]failure{}, underWay: map[errand]*fetch{}}
}

// Document fetches and reads the document at a program's address, and says for how many milliseconds it is good. An error
// is ErrSilent where the host did not answer, and ErrDocument where it answered with anything else.
func (f *Fetcher) Document(ctx context.Context, address Address) (Document, int64, error) {
	body, good, err := f.once(ctx, errand{program: address})
	if err != nil {
		return Document{}, 0, err
	}
	d, err := Read(body, address)
	if err != nil {
		return Document{}, 0, err
	}
	return d, good.Milliseconds(), nil
}

// Keys fetches the keys a document names an address for. The address was held against the document's host when the
// document was read, and is again here. Good ones are kept nowhere: a program that takes a key back wants that to hold
// now.
func (f *Fetcher) Keys(ctx context.Context, address Address, url string) (json.RawMessage, error) {
	at, err := ReadAddress(url)
	if err != nil || at.Host != address.Host {
		return nil, noDocument(errors.New("its keys are not on the host of the document"))
	}
	body, _, err := f.once(ctx, errand{program: address, keysAt: url})
	if err != nil {
		return nil, err
	}
	return ReadKeys(body)
}

// once does an errand, once for everybody who asks for the same at the same moment, and not at all where it failed within
// the last minute. What comes back was judged.
//
// Whoever is first asks the host, and the others wait for that, each for as long as their own context lives.
func (f *Fetcher) once(ctx context.Context, what errand) ([]byte, time.Duration, error) {
	f.mu.Lock()
	if was, failed := f.failed[what]; failed && f.now().Before(was.until) {
		f.mu.Unlock()
		return nil, 0, was.err
	}
	if other, underWay := f.underWay[what]; underWay {
		f.mu.Unlock()
		select {
		case <-other.done:
			return other.body, other.good, other.err
		case <-ctx.Done():
			return nil, 0, fmt.Errorf("%w: %w", ErrSilent, ctx.Err())
		}
	}
	mine := &fetch{done: make(chan struct{}), err: ErrSilent}
	f.underWay[what] = mine
	f.mu.Unlock()
	f.run(ctx, what, mine)
	return mine.body, mine.good, mine.err
}

// run asks the host, and leaves what came of it with the fetch.
//
// It runs in a context of its own. It ends with fetchIn and not with that of whoever was first, as others wait for it
// too, and it holds nothing of them, so that no trace and no baggage of their request goes out to a stranger's host.
//
// What a stranger serves is read on the way. If that ever breaks down, the ones who wait are let go all the same, with the
// error the fetch began with.
func (f *Fetcher) run(ctx context.Context, what errand, mine *fetch) {
	defer f.finish(what, mine)
	//nolint:contextcheck // on purpose, as said above
	own, stop := context.WithTimeout(context.Background(), fetchIn)
	defer stop()
	//nolint:contextcheck // the same
	body, good, err := f.get(own, what.address())
	if err == nil {
		err = what.judge(body)
	}
	switch {
	case err == nil:
		mine.body, mine.good = body, good
		f.told(ctx, "good")
	case errors.Is(err, ErrSilent):
		f.told(ctx, "silent")
	default:
		f.told(ctx, "bad")
	}
	mine.err = err
}

// finish lets those go who wait for a fetch, and remembers it where it failed. Both happen at once, so that nobody comes
// between them and asks the host again.
func (f *Fetcher) finish(what errand, mine *fetch) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.underWay, what)
	delete(f.failed, what)
	if mine.err != nil {
		f.remember(what, mine.err)
	}
	close(mine.done)
}

// remember keeps a failure for badFor. Where there are mostRemembered already, those that ran out make room for it, and
// any other where none did: whoever fills the memory gets a host asked again, and no more memory. The caller holds the
// lock.
func (f *Fetcher) remember(what errand, err error) {
	now := f.now()
	if len(f.failed) >= mostRemembered {
		maps.DeleteFunc(f.failed, func(_ errand, was failure) bool { return !now.Before(was.until) })
	}
	for other := range f.failed {
		if len(f.failed) < mostRemembered {
			break
		}
		delete(f.failed, other)
	}
	f.failed[what] = failure{err: err, until: now.Add(badFor)}
}

// get asks one address once. No answer in time, a 5xx and a 429 are ErrSilent, and everything else that is not a 200 with
// JSON is ErrDocument. The error never says the address, or what a guard found out about it: whoever asked could learn
// from it what is inside the host's network.
//
// It asks for the bytes as they are. A compressed answer could open to any size, so none is opened.
func (f *Fetcher) get(ctx context.Context, address string) ([]byte, time.Duration, error) {
	ask, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return nil, 0, noDocument(errors.New("nobody can ask at such an address"))
	}
	ask.Header.Set("Accept", "application/json")
	ask.Header.Set("Accept-Encoding", "identity")
	answer, err := f.client.Do(ask)
	if err != nil {
		return nil, 0, ErrSilent
	}
	defer func() { _ = answer.Body.Close() }()
	switch {
	case answer.StatusCode >= http.StatusInternalServerError || answer.StatusCode == http.StatusTooManyRequests:
		return nil, 0, ErrSilent
	case answer.StatusCode != http.StatusOK:
		return nil, 0, noDocument(errors.New("its host does not answer with 200"))
	case !isJSON(answer.Header):
		return nil, 0, noDocument(errors.New("it is not served as application/json, or is compressed"))
	}
	body, err := io.ReadAll(io.LimitReader(answer.Body, mostBytes+1))
	// Once the time is over the host sees nobody listen any more and may end its answer too. What came until then looks
	// whole and is not.
	if err != nil || ctx.Err() != nil {
		return nil, 0, ErrSilent
	}
	if len(body) > mostBytes {
		return nil, 0, noDocument(fmt.Errorf("it is longer than %d KiB", mostBytes>>10))
	}
	return body, goodFor(answer.Header), nil
}

// isJSON says whether an answer calls itself JSON, or something written in JSON, as it is.
func isJSON(header http.Header) bool {
	if coding := header.Get("Content-Encoding"); coding != "" && !strings.EqualFold(coding, "identity") {
		return false
	}
	kind, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	return err == nil && (kind == "application/json" || strings.HasSuffix(kind, "+json"))
}

// goodFor is for how long an answer counts, from its headers: its max-age less the time it lay in a cache already, and
// always between goodLeast and goodMost. A host that says nothing, or that it is not to be kept, gets goodLeast, as every
// request of the program would go to it otherwise.
func goodFor(header http.Header) time.Duration {
	good, named := time.Duration(math.MaxInt64), false
	for word := range strings.SplitSeq(strings.Join(header.Values("Cache-Control"), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(word), "=")
		switch strings.ToLower(name) {
		case "no-store", "no-cache":
			return goodLeast
		case "max-age":
			good, named = min(good, secondsOf(value)), true
		}
	}
	if !named {
		return goodLeast
	}
	return min(goodMost, max(goodLeast, good-secondsOf(header.Get("Age"))))
}

// secondsOf reads a number of seconds in a header, and is 0 for what is none or has more than 31 bits, which is the most
// that RFC 9111 has anybody read.
func secondsOf(value string) time.Duration {
	seconds, err := strconv.ParseUint(strings.Trim(value, `"`), 10, 31)
	if err != nil {
		return 0
	}
	return time.Duration(seconds) * time.Second
}
