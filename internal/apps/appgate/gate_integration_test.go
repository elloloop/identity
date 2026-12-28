package appgate

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// gateTool is a tool that signs nobody in. It keeps what it was sent, and says which page it was asked for.
type gateTool struct {
	mu   sync.Mutex
	sent []http.Header
}

func (g *gateTool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sent = append(g.sent, r.Header.Clone())
	_, _ = io.WriteString(w, "the tool at "+r.URL.RequestURI()) //nolint:gosec // G705: a stand-in that tells its test what it heard.
}

// seen returns how many requests reached the tool.
func (g *gateTool) seen() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.sent)
}

// last returns the headers of the last request that reached the tool.
func (g *gateTool) last(t *testing.T) http.Header {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	require.NotEmpty(t, g.sent)
	return g.sent[len(g.sent)-1]
}

// gateScene is a gate as it stands in the world: a proxy that asks it before two tools, each on a host of its own, and
// the identity service that it asks. All of them speak HTTP to each other.
type gateScene struct {
	clock         *gateClock
	service       *gateStandIn
	reports, wiki *gateTool
	proxy         *httptest.Server
	logs          *observer.ObservedLogs
}

func newGateScene(t *testing.T) *gateScene {
	t.Helper()
	clock := newGateClock()
	reports, wiki := gateTools()
	scene := &gateScene{clock: clock, service: newGateStandIn(t, clock, reports, wiki), reports: &gateTool{}, wiki: &gateTool{}}
	scene.proxy, scene.logs = scene.gate(t, scene.service.config())
	return scene
}

// gate starts one more copy of the gate, behind a proxy of its own and before the same tools.
func (s *gateScene) gate(t *testing.T, config Config) (proxy *httptest.Server, logs *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	gate, err := New(config, gateKey(1), s.service.remote(), zap.New(core), s.clock.now)
	require.NoError(t, err)
	at := httptest.NewServer(gate.Handler())
	t.Cleanup(at.Close)
	to, err := url.Parse(at.URL)
	require.NoError(t, err)
	hands := &gateProxy{
		gate: at.URL, toGate: &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(to) }},
		client: at.Client(), tools: map[string]gateBehind{},
	}
	hands.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for i, tool := range []*gateTool{s.reports, s.wiki} {
		names := config.Tools[i].Headers
		hands.tools[config.Tools[i].Name] = gateBehind{tool: tool, headers: []string{names.User, names.Name, names.Address, names.Role}}
	}
	proxy = httptest.NewTLSServer(hands)
	t.Cleanup(proxy.Close)
	return proxy, logs
}

// gateBehind is a tool as the proxy knows it, with the headers that it takes from the gate.
type gateBehind struct {
	tool    http.Handler
	headers []string
}

// gateProxy is a proxy that is set up as a gate wants it.
type gateProxy struct {
	gate   string
	toGate *httputil.ReverseProxy
	client *http.Client
	tools  map[string]gateBehind
}

func (p *gateProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, _, _ := strings.Cut(r.Host, ".")
	network, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	r.Header.Set("X-Real-Ip", network)
	if strings.HasPrefix(r.URL.Path, ownPath) {
		p.toGate.ServeHTTP(w, r)
		return
	}
	asks, err := http.NewRequestWithContext(r.Context(), http.MethodGet, p.gate+askPath+name, nil) //nolint:gosec // G704: a proxy of the test asks the test's own gate.
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	asks.Header = r.Header.Clone()
	asks.Header.Set("X-Forwarded-Method", r.Method)
	asks.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
	says, err := p.client.Do(asks) //nolint:gosec // G704: a proxy of the test asks the test's own gate.
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = says.Body.Close() }()
	if says.StatusCode != http.StatusOK {
		status := says.StatusCode
		if to := says.Header.Get("Location"); to != "" {
			w.Header().Set("Location", to)
			status = http.StatusFound
		}
		w.WriteHeader(status)
		return
	}
	behind := p.tools[name]
	for _, header := range behind.headers {
		if header != "" {
			r.Header.Set(header, says.Header.Get(header))
		}
	}
	behind.tool.ServeHTTP(w, r)
}

// gateBrowser is a browser with cookies of its own.
type gateBrowser struct{ client *http.Client }

// newGateBrowser returns a browser whose requests to the tools reach proxy.
func newGateBrowser(t *testing.T, proxy *httptest.Server) *gateBrowser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := *proxy.Client()
	client.Jar = jar
	return &gateBrowser{client: &client}
}

// moved returns the same browser with its cookies, whose requests reach another proxy from now on.
func (b *gateBrowser) moved(proxy *httptest.Server) *gateBrowser {
	client := *proxy.Client()
	client.Jar = b.client.Jar
	return &gateBrowser{client: &client}
}

// gatePage is where a browser ended up, and what it showed there.
type gatePage struct {
	status   int
	at, body string
	location string
}

// opens opens a page as a person does, and goes wherever it is sent.
func (b *gateBrowser) opens(t *testing.T, address string) gatePage {
	t.Helper()
	return b.asks(t, address, map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none", "X-User": "somebody else"})
}

// runs asks for an address as the script of a page does.
func (b *gateBrowser) runs(t *testing.T, address string) gatePage {
	t.Helper()
	return b.asks(t, address, map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin", "Accept": "*/*"})
}

func (b *gateBrowser) asks(t *testing.T, address string, headers map[string]string) gatePage {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, address, nil)
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	res, err := b.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return gatePage{status: res.StatusCode, at: res.Request.URL.String(), body: string(body), location: res.Header.Get("Location")}
}

const (
	gateReports = "https://reports.example.com"
	gateWiki    = "https://wiki.example.com"
	gateAsked   = identityv1connect.IdentityServiceCheckAppAccessProcedure
)

func TestAToolBehindTheGate(t *testing.T) {
	t.Parallel()
	scene := newGateScene(t)
	browser := newGateBrowser(t, scene.proxy)

	script := browser.runs(t, gateReports+"/api/sales")
	assert.Equal(t, http.StatusUnauthorized, script.status)
	assert.Empty(t, script.location)
	assert.Zero(t, scene.reports.seen())

	// Sent to sign in, and back to the page that was wanted.
	shown := browser.opens(t, gateReports+"/sales?from=1&to=2")
	assert.Equal(t, gatePage{status: http.StatusOK, at: gateReports + "/sales?from=1&to=2", body: "the tool at /sales?from=1&to=2"}, shown)
	assert.Equal(t, 1, scene.service.called(gateSignInPath))
	sent := scene.reports.last(t)
	assert.Equal(t, []string{"user-of-session-1"}, sent.Values("X-User"), "and not what the browser made up")
	assert.Equal(t, "Zoë Example", sent.Get("X-Name"))
	assert.Equal(t, "zoe@acme.example", sent.Get("X-Email"))
	assert.Equal(t, "Editor", sent.Get("X-Role"))

	// A hundred requests at once, half of them of a script, ask no more than the sign-in did.
	seen := scene.reports.seen()
	begin := make(chan struct{})
	var everybody sync.WaitGroup
	statuses := make([]int, 100)
	for i := range statuses {
		everybody.Go(func() {
			<-begin
			statuses[i] = browser.status(gateReports+"/api/sales", i%2 == 0)
		})
	}
	close(begin)
	everybody.Wait()
	for i, status := range statuses {
		assert.Equal(t, http.StatusOK, status, "request %d", i)
	}
	assert.Equal(t, seen+100, scene.reports.seen())
	assert.Equal(t, 1, scene.service.called(gateAsked))

	// The second tool takes none of the cookies of the first, neither from the browser nor put there by hand.
	assert.Equal(t, http.StatusUnauthorized, browser.runs(t, gateWiki+"/").status)
	reports, err := url.Parse(gateReports)
	require.NoError(t, err)
	wiki, err := url.Parse(gateWiki)
	require.NoError(t, err)
	assert.Empty(t, browser.client.Jar.Cookies(wiki))
	thief := newGateBrowser(t, scene.proxy)
	taken := browser.client.Jar.Cookies(reports)
	require.Len(t, taken, 3)
	for _, cookie := range taken {
		cookie.Path, cookie.Secure = "/", true
	}
	thief.client.Jar.SetCookies(wiki, taken)
	assert.Equal(t, http.StatusUnauthorized, thief.runs(t, gateWiki+"/").status)
	assert.Zero(t, scene.wiki.seen())
	assert.Equal(t, "the tool at /", browser.opens(t, gateWiki+"/").body)
	assert.Equal(t, "zoe@acme.example", scene.wiki.last(t).Get("Remote-Email"))

	// The answer turns to no. What was said lasts for its minute, and then the browser is sent to sign in, where it is
	// refused.
	scene.service.sessions.ends("session-1")
	scene.service.set(func() { scene.service.denied = true })
	seen = scene.reports.seen()
	assert.Equal(t, http.StatusOK, browser.opens(t, gateReports+"/").status)
	scene.clock.pass(time.Minute)
	refused := browser.opens(t, gateReports+"/")
	assert.Equal(t, http.StatusForbidden, refused.status)
	assert.Contains(t, refused.body, saysNotOpened)
	assert.True(t, strings.HasPrefix(refused.at, gateReports+"/.gate/reports/back?"), refused.at)
	assert.Equal(t, http.StatusUnauthorized, browser.runs(t, gateReports+"/api/sales").status)
	assert.Equal(t, seen+1, scene.reports.seen(), "the tool sees none of these")

	// Somebody signs out of the second tool: the app session ends at the service too.
	page := browser.opens(t, gateWiki+"/.gate/wiki/sign-out")
	assert.Equal(t, http.StatusForbidden, page.status, "it leads to the front page, and that to the sign-in")
	assert.Equal(t, 1, scene.service.called(gateSignOutPath))
	found, err := scene.service.sessions.Check(t.Context(), Tool{}, "session-2", gateDesk)
	require.NoError(t, err)
	assert.False(t, found.Open)
}

// status asks for an address and returns the status alone. It may be called from many goroutines.
func (b *gateBrowser) status(address string, page bool) int {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, address, nil)
	if err != nil {
		return 0
	}
	if page {
		req.Header.Set("Sec-Fetch-Mode", "navigate")
	}
	res, err := b.client.Do(req)
	if err != nil {
		return 0
	}
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode
}

func TestTheServiceIsAway(t *testing.T) {
	t.Parallel()

	t.Run("an outage, and its end", func(t *testing.T) {
		t.Parallel()
		scene := newGateScene(t)
		second, _ := scene.gate(t, scene.service.config())
		page := gateReports + "/sales"

		inside := newGateBrowser(t, scene.proxy)
		require.Equal(t, http.StatusOK, inside.opens(t, page).status)
		stranger := newGateBrowser(t, scene.proxy)

		// Somebody else was refused on the second copy before the outage.
		refused := newGateBrowser(t, scene.proxy)
		require.Equal(t, http.StatusOK, refused.opens(t, page).status)
		scene.service.sessions.ends("session-2")
		refusedThere := refused.moved(second)
		require.Equal(t, http.StatusUnauthorized, refusedThere.runs(t, page).status)

		scene.service.set(func() { scene.service.stopped = true })
		assert.Equal(t, http.StatusOK, inside.opens(t, page).status)
		scene.clock.pass(time.Minute)
		assert.Equal(t, http.StatusOK, inside.opens(t, page).status)
		assert.Equal(t, "user-of-session-1", scene.reports.last(t).Get("X-User"))
		assert.Equal(t, http.StatusOK, inside.moved(second).opens(t, page).status, "a copy that never asked goes by the cookie")
		assert.Equal(t, http.StatusUnauthorized, refusedThere.runs(t, page).status, "a no is not undone by an outage")

		away := stranger.opens(t, page)
		assert.Equal(t, http.StatusServiceUnavailable, away.status)
		assert.Contains(t, away.body, saysAway)

		// One line tells of the outage, however many requests come.
		assert.Len(t, scene.logs.FilterMessage("identity_service_away").All(), 1)

		// It comes back. The gate asks again five seconds after it last did, and by then the session is closed.
		scene.service.set(func() { scene.service.stopped = false })
		scene.service.sessions.ends("session-1")
		scene.clock.pass(askPause - time.Millisecond)
		assert.Equal(t, http.StatusOK, inside.runs(t, page).status)
		scene.clock.pass(time.Millisecond)
		assert.Equal(t, http.StatusUnauthorized, inside.runs(t, page).status)
		assert.Len(t, scene.logs.FilterMessage("identity_service_back").All(), 1)
		assert.Equal(t, http.StatusOK, stranger.opens(t, page).status)
	})

	t.Run("at the end of the app session", func(t *testing.T) {
		t.Parallel()
		scene := newGateScene(t)
		scene.service.set(func() { scene.service.lasts = 10 * time.Minute })
		second, _ := scene.gate(t, scene.service.config())
		page := gateReports + "/sales"
		inside := newGateBrowser(t, scene.proxy)
		require.Equal(t, http.StatusOK, inside.opens(t, page).status)
		there := inside.moved(second)

		scene.service.set(func() { scene.service.stopped = true })
		scene.clock.pass(10*time.Minute - time.Millisecond)
		assert.Equal(t, http.StatusOK, inside.opens(t, page).status)
		assert.Equal(t, http.StatusOK, there.opens(t, page).status)
		seen := scene.reports.seen()
		scene.clock.pass(time.Millisecond)
		assert.Equal(t, http.StatusServiceUnavailable, inside.opens(t, page).status)
		assert.Equal(t, http.StatusServiceUnavailable, there.opens(t, page).status)
		assert.Equal(t, seen, scene.reports.seen())
	})

	t.Run("a wrong secret is no outage", func(t *testing.T) {
		t.Parallel()
		scene := newGateScene(t)
		page := gateReports + "/sales"
		inside := newGateBrowser(t, scene.proxy)
		require.Equal(t, http.StatusOK, inside.opens(t, page).status)

		scene.service.set(func() { scene.service.secrets["oidc_reports"] = "a new secret" })
		scene.clock.pass(time.Minute)
		assert.Equal(t, http.StatusUnauthorized, inside.runs(t, page).status)
		lines := scene.logs.FilterMessage("app_not_known").All()
		require.Len(t, lines, 1)
		assert.Equal(t, zapcore.ErrorLevel, lines[0].Level)
		assert.Equal(t, "reports", lines[0].ContextMap()["tool"])

		assert.Equal(t, http.StatusBadGateway, inside.opens(t, page).status, "nor does a new sign-in go through")
		assert.Len(t, scene.logs.FilterMessage("sign_in_failed").FilterLevelExact(zapcore.ErrorLevel).All(), 1)
	})
}
