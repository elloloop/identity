package grant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// knownWeb is a host on this machine that serves the documents of programs, each good for an hour. It is every name
// under example.com.
type knownWeb struct {
	asked atomic.Int64

	mu     sync.Mutex
	serves map[string]map[string]any // by address
	status int                       // where it is not zero, the host answers everything with it
}

// newKnownWeb starts the host, and has the programs of the bench read from it, by the bench's clock.
func newKnownWeb(t *testing.T, b *bench) *knownWeb {
	t.Helper()
	web := &knownWeb{serves: map[string]map[string]any{}}
	server := httptest.NewTLSServer(web)
	t.Cleanup(server.Close)
	now := func() time.Time { return time.UnixMilli(b.clock.Load()) }
	b.d.Documents = document.NewFetcher(server.Client(), now, func(context.Context, string) {})
	return web
}

func (h *knownWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.asked.Add(1)
	h.mu.Lock()
	status, says := h.status, h.serves["https://"+r.Host+r.URL.Path]
	h.mu.Unlock()
	if status == 0 && says == nil {
		status = http.StatusNotFound
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=3600")
	_ = json.NewEncoder(w).Encode(says) // A browser that went away is no fault of the host.
}

// answers has the host answer everything with a status, and with its documents again where it is zero.
func (h *knownWeb) answers(status int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = status
}

// says serves a document at an address, with what change makes of it.
func (h *knownWeb) says(address, name string, redirects []string, change func(says map[string]any)) {
	served := map[string]any{"client_id": address, "client_name": name, "redirect_uris": redirects}
	change(served)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.serves[address] = served
}

// knownRequest sends a request of a program that is good but for what its document says, and returns where the browser
// goes.
func knownRequest(ctx context.Context, b *bench, clientID, resource, redirect string) (string, error) {
	return b.Authorize(ctx, Ask{
		ResponseType: "code", ClientID: clientID, RedirectURI: redirect, State: "a state",
		Challenge: base64.RawURLEncoding.EncodeToString(benchDigest("a verifier")), Method: "S256",
		Resources: []string{resource}, Network: benchNetwork,
	})
}

func TestAHostChangesWhatItSays(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	web := newKnownWeb(t, b)
	tasks, _ := b.serves(ctx, t, "tasks", "tasks:read")
	const (
		clientID = "https://code.example.com/program.json"
		moved    = "http://localhost/moved"
		hour     = 60 * benchMinute
		// A failure of a host is remembered for a minute, and is over by then.
		aMinuteLater = benchMinute + 1
	)
	oldKey, newKey := newClientKey(t, "key-1"), newClientKey(t, "key-2")
	signsWith := func(key clientKey) func(says map[string]any) {
		return func(says map[string]any) {
			says["token_endpoint_auth_method"], says["jwks"] = AuthKeys, key.set(t)
		}
	}
	goes := func(redirect string) {
		t.Helper()
		page, err := knownRequest(ctx, b, clientID, tasks.Resource, redirect)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(page, benchOrigin+AskPage+"?"), page)
	}
	refuses := func(redirect string, code connect.Code, reason refusal.Reason) {
		t.Helper()
		page, err := knownRequest(ctx, b, clientID, tasks.Resource, redirect)
		benchRefused(t, err, code, reason)
		require.Empty(t, page)
	}
	proves := func(key clientKey) error {
		_, err := b.calling(ctx, Credentials{ClientID: clientID, Assertion: key.signs(t, clientID, b.now()), Network: benchNetwork})
		return err
	}

	web.says(clientID, "Code", []string{benchHere}, signsWith(oldKey))
	goes(benchHere)
	require.NoError(t, proves(oldKey))
	require.Equal(t, int64(1), web.asked.Load())
	alice := b.person(ctx, t, "alice")
	b.acts(b.signedIn(ctx, t, alice, ""), t, clientID, tasks.Resource)
	lives := b.alive(ctx, t, alice)
	require.NotEmpty(t, lives)

	// Within its time the old one is used, and nobody asks the host.
	web.says(clientID, "Code two", []string{moved}, signsWith(newKey))
	b.clock.Add(hour - 1)
	goes(benchHere)
	refuses(moved, connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid)
	require.NoError(t, proves(oldKey))
	require.Equal(t, int64(1), web.asked.Load())

	// After it the new one is, as a whole.
	b.clock.Add(1)
	goes(moved)
	refuses(benchHere, connect.CodeInvalidArgument, refusal.ProgramRedirectInvalid)
	benchRefused(t, proves(oldKey), connect.CodeUnauthenticated, refusal.ProgramProofWrong)
	require.NoError(t, proves(newKey))
	row, err := b.d.Programs.Get(ctx, clientID)
	require.NoError(t, err)
	require.Equal(t, "Code two", row.Name)
	require.Equal(t, int64(2), web.asked.Load())

	// It becomes another program's, and what was kept is not used in its place, nor once the host is silent.
	web.says(clientID, "Code two", []string{moved}, func(says map[string]any) { says["client_id"] = clientID + "/other" })
	b.clock.Add(hour)
	refuses(moved, connect.CodeFailedPrecondition, refusal.ProgramDocumentInvalid)
	refuses(moved, connect.CodeFailedPrecondition, refusal.ProgramDocumentInvalid)
	require.Equal(t, int64(3), web.asked.Load(), "a host that failed is left alone for a minute")
	web.answers(http.StatusServiceUnavailable)
	b.clock.Add(aMinuteLater)
	refuses(moved, connect.CodeUnavailable, refusal.ProgramSilent)

	// It is a program again, and then its host is silent: what it said last serves for a day more and not longer.
	web.answers(0)
	web.says(clientID, "Code three", []string{moved}, signsWith(newKey))
	b.clock.Add(aMinuteLater)
	goes(moved)
	web.answers(http.StatusServiceUnavailable)
	b.clock.Add(hour)
	goes(moved)
	b.clock.Add(23 * hour)
	goes(moved)
	b.clock.Add(2 * hour)
	refuses(moved, connect.CodeUnavailable, refusal.ProgramSilent)
	web.answers(0)
	b.clock.Add(aMinuteLater)
	goes(moved)

	// The host takes the program down: at once there is none.
	web.answers(http.StatusNotFound)
	b.clock.Add(hour)
	refuses(moved, connect.CodeFailedPrecondition, refusal.ProgramDocumentInvalid)

	assert.Equal(t, lives, b.alive(ctx, t, alice), "what people said yes to went on all the time")
	assert.Equal(t, "1", b.text(ctx, t, `SELECT count(*)::text FROM programs WHERE project_id = $1`, identity.ProjectOf(ctx).ID))
}

func TestManyMeetAProgramAtOnce(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	web := newKnownWeb(t, b)
	const clientID = "https://code.example.com/program.json"
	web.says(clientID, "Code", []string{benchHere}, func(map[string]any) {})
	for _, err := range together(t, 20, func(int) error {
		p, err := b.meet(ctx, clientID, benchNetwork)
		if err == nil && (p == nil || p.Name != "Code") {
			err = fmt.Errorf("met another program: %v", p)
		}
		return err
	}) {
		require.NoError(t, err)
	}
	assert.Equal(t, "1", b.text(ctx, t, `SELECT count(*)::text FROM programs WHERE project_id = $1`, identity.ProjectOf(ctx).ID))
}

func TestRegistrationsFillNothing(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	const most, fromOne = 100, 20
	b.d.Limits.Unused = most
	ctx = b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.RegistrationsAnHour = fromOne })
	other := knownOther(ctx, t, b)
	_, err := b.Register(other, []byte(registerBody), benchNetwork)
	require.NoError(t, err)

	// One network sends a thousand.
	var one Registered
	for i := range 1000 {
		made, err := b.Register(ctx, []byte(registerBody), benchNetwork)
		if i < fromOne {
			require.NoError(t, err)
			one = made
			continue
		}
		registerWaits(t, err)
	}
	require.Equal(t, strconv.Itoa(fromOne), registerRows(ctx, t, b))

	// A thousand networks send one each, and fifty of them at the same moment for the last ten places.
	const last = 10
	network := func(i int) string { return fmt.Sprintf("198.18.%d.%d", i/250, i%250+1) }
	room := most - fromOne - last
	for i := range room {
		_, err := b.Register(ctx, []byte(registerBody), network(i))
		require.NoError(t, err)
	}
	second, taken := b.second(), 0
	for _, err := range together(t, 50, func(i int) error {
		on := b.Service
		if i%2 == 1 {
			on = second
		}
		_, err := on.Register(ctx, []byte(registerBody), network(room+i))
		return err
	}) {
		if err == nil {
			taken++
			continue
		}
		registerWaits(t, err)
	}
	require.Equal(t, last, taken)
	for i := room + 50; i < 1000; i++ {
		_, err := b.Register(ctx, []byte(registerBody), network(i))
		registerWaits(t, err)
	}
	require.Equal(t, strconv.Itoa(most), registerRows(ctx, t, b))

	// One that somebody uses is not counted.
	require.NoError(t, b.d.Programs.Used(ctx, one.ClientID, b.now(), benchMinute))
	_, err = b.Register(ctx, []byte(registerBody), network(1000))
	require.NoError(t, err)
	_, err = b.Register(ctx, []byte(registerBody), network(1001))
	registerWaits(t, err)

	// After a day and a sweep there is room again, and the one that is used is still there.
	b.clock.Add(unusedMs + 1)
	_, err = b.SweepRows(ctx)
	require.NoError(t, err)
	require.Equal(t, "1", registerRows(ctx, t, b))
	used, err := b.program(ctx, one.ClientID)
	require.NoError(t, err)
	require.NotNil(t, used)
	_, err = b.Register(ctx, []byte(registerBody), benchNetwork)
	require.NoError(t, err)

	assert.Equal(t, "1", registerRows(other, t, b), "another project is as it was")
}

func TestAWrongSecretSaysNothing(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.serves(ctx, t, "tasks", "tasks:read")
	const secret, wrong = "the secret of the app", "a wrong secret"
	other := knownOther(ctx, t, b)
	b.serves(other, t, "tasks", "tasks:read")
	signer, _ := clientWithKeys(ctx, t, b, "robot", "")
	stranger := newClientKey(t, "key-1")

	var words []string
	seen := map[string]identity.Refusal{}
	for name, c := range map[string]struct {
		clientID                       string
		withSecret, withWord, withNone string // the word of the log for each; empty is right
	}{
		"an app with a secret": {clientWithSecret(ctx, t, b, "reports", secret), whySecretWrong, whyOtherProof, whyNoProof},
		"an app without one":   {b.known(ctx, t, "code", identity.ProgramByApp), whyNothingAsked, whyNothingAsked, ""},
		"one of another project": {
			clientWithSecret(other, t, b, "elsewhere", wrong), whyNoProgram, whyNoProgram, whyNoProgram,
		},
		"one that is turned off": {
			clientWithSecret(ctx, t, b, "off", wrong, func(client *store.OIDCClient, _ *identity.App) { client.Disabled = true }),
			whyAppOff, whyAppOff, whyAppOff,
		},
		"one that acts nowhere": {
			clientWithSecret(ctx, t, b, "nowhere", wrong, func(_ *store.OIDCClient, app *identity.App) { app.ActsAt = json.RawMessage(`[]`) }),
			whyActsNowhere, whyActsNowhere, whyActsNowhere,
		},
		"a program with keys": {signer, whyOtherProof, whyWordWrong, whyNoProof},
		"none at all":         {identity.NewID(), whyNoProgram, whyNoProgram, whyNoProgram},
	} {
		word := stranger.signs(t, c.clientID, b.now())
		words = append(words, word)
		for _, sent := range []struct {
			with string
			is   Credentials
			why  string
		}{
			{"a wrong secret", Credentials{ClientID: c.clientID, Secret: wrong}, c.withSecret},
			{"a wrong word", Credentials{ClientID: c.clientID, Assertion: word}, c.withWord},
			{"nothing", Credentials{ClientID: c.clientID}, c.withNone},
		} {
			sent.is.Network = benchNetwork
			before := b.logs.Len()
			p, err := b.calling(ctx, sent.is)
			if sent.why == "" {
				require.NoError(t, err, name)
				require.NotNil(t, p)
				continue
			}
			require.Nil(t, p)
			seen[name+", with "+sent.with] = benchRefused(t, err, connect.CodeUnauthenticated, refusal.ProgramProofWrong)
			lines := b.logs.All()[before:]
			require.Len(t, lines, 1, name)
			assert.Equal(t, sent.why, lines[0].ContextMap()["why"], "%s, with %s", name, sent.with)
		}
	}
	for name, refused := range seen {
		assert.Equal(t, "The program did not show who it is.", refused.Say, name)
		assert.Nil(t, refused.Detail, name)
		assert.Empty(t, refused.Missing, name)
	}
	for _, line := range b.logs.All() {
		text := fmt.Sprint(line.Message, line.ContextMap())
		for _, hidden := range append([]string{secret, wrong, clientDigest(secret), clientDigest(wrong)}, words...) {
			assert.NotContains(t, text, hidden)
		}
	}
}
