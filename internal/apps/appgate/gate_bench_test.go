package appgate

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// The networks that people ask from.
const (
	gateDesk = "203.0.113.5"
	gateCafe = "198.51.100.9"
)

// errGateAway is what a call comes back with while the service does not answer.
var errGateAway = connect.NewError(connect.CodeUnavailable, errors.New("nothing answers"))

// gateClock is a clock that stands still until it is moved. It is years away from the wall clock, so that a test fails
// where something reads that one.
type gateClock struct{ ms atomic.Int64 }

func newGateClock() *gateClock {
	c := &gateClock{}
	c.ms.Store(time.Date(2031, time.March, 4, 12, 0, 0, 0, time.UTC).UnixMilli())
	return c
}

func (c *gateClock) now() int64 { return c.ms.Load() }

// in returns the time that comes after d.
func (c *gateClock) in(d time.Duration) int64 { return c.now() + d.Milliseconds() }

func (c *gateClock) pass(d time.Duration) { c.ms.Add(d.Milliseconds()) }

// gateFake is an identity service that answers as a test tells it to.
type gateFake struct {
	clock *gateClock
	// before runs at the beginning of each question about a session, outside the lock.
	before func(ctx context.Context)

	mu     sync.Mutex
	err    error
	open   map[string]answer
	closed []string
	asked  int
	codes  map[string]gateCode
}

// gateCode is a code that somebody comes back with: whose session it opens, and what it was asked for with.
type gateCode struct{ session, challenge, nonce string }

// opens opens a session of somebody new, and returns what a cookie of theirs holds.
func (f *gateFake) opens(session string, untilMs int64) answer {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open[session] = answer{
		SessionID: session, Open: true, UserID: "user-of-" + session, Name: "Zoë Example", Address: "zoe@acme.example",
		Role: "Editor", ExpiresAtMs: untilMs,
	}
	inside := f.open[session]
	inside.Open = false
	return inside
}

func (f *gateFake) ends(session string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, session)
}

// goes sets what every call comes back with instead of an answer. Nil lets it answer again.
func (f *gateFake) goes(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// refusesFrom lets nobody in from a network.
func (f *gateFake) refusesFrom(network string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, network)
}

// asks returns how often it was asked about a session.
func (f *gateFake) asks() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

func (f *gateFake) Check(ctx context.Context, _ Tool, sessionID, network string) (answer, error) {
	if f.before != nil {
		f.before(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	if f.err != nil {
		return answer{}, f.err
	}
	found, open := f.open[sessionID]
	if !open || slices.Contains(f.closed, network) {
		return answer{SessionID: sessionID}, nil
	}
	found.AskAgainMs = f.clock.in(time.Minute)
	return found, nil
}

func (f *gateFake) SignInURL(_ context.Context, tool Tool, state, nonce, challenge string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	return "https://login.example.com/sign-in?" + url.Values{
		"client_id": {tool.ClientID}, "state": {state}, "nonce": {nonce}, "code_challenge": {challenge},
	}.Encode(), nil
}

// signsIn is the person who was sent to address and signed in: it returns a code for the session, which passes with the
// verifier and the nonce of that sign-in alone.
func (f *gateFake) signsIn(t *testing.T, address, session string) string {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	f.mu.Lock()
	defer f.mu.Unlock()
	code := "code-of-" + session
	f.codes[code] = gateCode{session: session, challenge: at.Query().Get("code_challenge"), nonce: at.Query().Get("nonce")}
	return code
}

func (f *gateFake) Redeem(_ context.Context, _ Tool, code, verifier, nonce string) (sessionID, idToken string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", "", f.err
	}
	known, ok := f.codes[code]
	if !ok || digest(verifier) != known.challenge || nonce != known.nonce {
		return "", "", &refusedError{code: codeSpent}
	}
	delete(f.codes, code)
	return known.session, "id-token-of-" + known.session, nil
}

func (f *gateFake) SignOutURL(_ context.Context, tool Tool, idToken string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	return "https://login.example.com/sign-out?" + url.Values{"client_id": {tool.ClientID}, "id_token_hint": {idToken}}.Encode(), nil
}

// gateBench is a gate before the two tools of gateConfig, with a service that is a gateFake.
type gateBench struct {
	clock   *gateClock
	service *gateFake
	gate    *Gate
	answers *answers
	logs    *observer.ObservedLogs
}

func newGateBench(t *testing.T) *gateBench {
	t.Helper()
	clock := newGateClock()
	service := &gateFake{clock: clock, open: map[string]answer{}, codes: map[string]gateCode{}}
	core, logs := observer.New(zapcore.DebugLevel)
	gate, err := New(gateConfig(), gateKey(1), service, zap.New(core), clock.now)
	require.NoError(t, err)
	return &gateBench{clock: clock, service: service, gate: gate, answers: gate.answers, logs: logs}
}

// about asks the memory about a session in the first tool.
func (b *gateBench) about(inside answer, network string) (answer, bool) {
	return b.answers.about(context.Background(), gateConfig().Tools[0], inside, network, b.clock.now())
}

// inside wants a session to be open.
func (b *gateBench) inside(t *testing.T, who answer, network string) {
	t.Helper()
	found, ok := b.about(who, network)
	require.True(t, ok, "there is an answer")
	assert.True(t, found.Open, "it is open")
	assert.Equal(t, who.UserID, found.UserID)
}

// outside wants a no about a session, which tells nothing of the person.
func (b *gateBench) outside(t *testing.T, who answer, network string) {
	t.Helper()
	found, ok := b.about(who, network)
	require.True(t, ok, "there is an answer")
	assert.False(t, found.Open, "it is closed")
	assert.Empty(t, found.UserID+found.Name+found.Address+found.Role)
}

// onlyLine wants the log to hold one line and returns it.
func (b *gateBench) onlyLine(t *testing.T, level zapcore.Level, says string) observer.LoggedEntry {
	t.Helper()
	lines := b.logs.All()
	require.Len(t, lines, 1)
	assert.Equal(t, level, lines[0].Level)
	assert.Equal(t, says, lines[0].Message)
	return lines[0]
}

// cookie returns the cookie of somebody who is inside a tool.
func (b *gateBench) cookie(t *testing.T, tool string, who answer) *http.Cookie {
	t.Helper()
	text, err := b.gate.seal.seal(insideUse, tool, who)
	require.NoError(t, err)
	return &http.Cookie{Name: insideCookie, Value: text} //nolint:gosec // G124: what a test's own browser brings, which no page sets.
}

// send sends a request to the gate and returns the answer. Every request says where it came from, as the proxy does.
func (b *gateBench) send(method, target string, changes ...func(r *http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	r.Header.Set("X-Real-Ip", gateDesk)
	for _, change := range changes {
		change(r)
	}
	w := httptest.NewRecorder()
	b.gate.Handler().ServeHTTP(w, r)
	return w
}

// begins begins a sign-in for a tool, and returns where the browser is sent and the cookie it gets.
func (b *gateBench) begins(t *testing.T, tool, back string, changes ...func(r *http.Request)) (address string, browser *http.Cookie) {
	t.Helper()
	w := b.send(http.MethodGet, ownPath+tool+startWord+"?back="+url.QueryEscape(back), changes...)
	require.Equal(t, http.StatusFound, w.Code)
	browser = gateSet(t, w, browserCookie)
	require.NotNil(t, browser)
	return w.Header().Get("Location"), browser
}

// comesBack comes back to a tool from the sign-in begun at address, with what the identity service adds.
func (b *gateBench) comesBack(
	t *testing.T, tool, address string, adds url.Values, changes ...func(r *http.Request),
) *httptest.ResponseRecorder {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	query := url.Values{"state": {at.Query().Get("state")}}
	maps.Copy(query, adds)
	return b.send(http.MethodGet, ownPath+tool+backWord+"?"+query.Encode(), changes...)
}

// enters signs somebody in to the first tool, and returns the cookies that they have inside it.
func (b *gateBench) enters(t *testing.T, session string) (inside, idToken *http.Cookie) {
	t.Helper()
	address, browser := b.begins(t, "reports", "/")
	w := b.comesBack(t, "reports", address, url.Values{"code": {b.service.signsIn(t, address, session)}}, gateWith(browser))
	require.Equal(t, http.StatusFound, w.Code)
	inside, idToken = gateSet(t, w, insideCookie), gateSet(t, w, idTokenCookie)
	require.NotNil(t, inside)
	require.NotNil(t, idToken)
	return inside, idToken
}

// gateWith adds cookies to a request.
func gateWith(cookies ...*http.Cookie) func(r *http.Request) {
	return func(r *http.Request) {
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
	}
}

// gateHeader sets a header of a request, or takes it away where value is empty.
func gateHeader(name, value string) func(r *http.Request) {
	return func(r *http.Request) {
		r.Header.Del(name)
		if value != "" {
			r.Header.Set(name, value)
		}
	}
}

// gateOpens makes a request the one that a proxy asks with when a person opens a page of a tool.
func gateOpens(uri string) func(r *http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("X-Forwarded-Method", http.MethodGet)
		r.Header.Set("X-Forwarded-Uri", uri)
	}
}

// gateSet returns the cookie an answer sets, and nil where it sets none of that name.
func gateSet(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, line := range w.Header().Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		require.NoError(t, err)
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}
