//go:build e2e || load

package ways

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps/appgate"
)

const (
	// appGateInside is the cookie by which the gate that ships knows who is inside.
	appGateInside = "__Host-gate"
	// appGateNetwork is the header the proxy tells the gate a browser's network in.
	appGateNetwork = "X-Real-Ip"
)

// appHeaders are the headers a tool behind a gate reads who somebody is from.
var appHeaders = appgate.Headers{User: "X-User", Name: "X-Name", Address: "X-Address", Role: "X-Role"}

// appGate is a tool that signs nobody in, with the proxy before it, which asks the gate that ships about every request.
type appGate struct {
	a *App
	// at is where the gate listens, and through leads to its own pages.
	at      *url.URL
	through *httputil.ReverseProxy
	asks    *http.Client
	// reached counts the requests that came to the tool.
	reached atomic.Int64

	// mu guards opened, which are the sessions the gate got, by the code it got each for.
	mu     sync.Mutex
	opened map[string]string
}

// gatePath is where the gate's own pages are at the tool's address.
func (a *App) gatePath() string { return "/.gate/" + a.slug }

// gated puts the gate that ships before the tool, set by the files somebody who runs one writes.
func (a *App) gated() {
	t := a.w.T
	t.Helper()
	files := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(files, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatalf("writing the settings of the gate of %s: %v", a.name(), err)
		}
		return path
	}
	key := hostKey("the gate of " + a.Server.Name)
	a.w.secret("the key of a gate", key)
	config, sealsWith, err := appgate.ReadConfig(write("gate.json", a.w.asJSON(appgate.Config{
		Listen: "127.0.0.1:0", Issuer: a.issuer(), API: a.atService(""), KeyFile: write("key", key), NetworkHeader: appGateNetwork,
		Tools: []appgate.Tool{{
			Name: a.slug, Origin: a.Server.URL, ClientID: a.Client.GetClientId(), SecretFile: write("secret", a.Secret),
			Headers: appHeaders, Redirects: true,
		}},
	})))
	if err != nil {
		t.Fatalf("reading the settings of the gate of %s: %v", a.name(), err)
	}
	now := func() int64 { return a.w.Clock.Now().UnixMilli() }
	g := &appGate{a: a, opened: map[string]string{}, asks: &http.Client{Timeout: answersWithin, CheckRedirect: staysThere}}
	service := appService{appgate.NewRemote(a.issuer(), a.atService(""), a.caller(), now), g}
	gate, err := appgate.New(config, sealsWith, service, zap.New(a.w.Log.core), now)
	if err != nil {
		t.Fatalf("starting the gate of %s: %v", a.name(), err)
	}
	server := httptest.NewServer(gate.Handler())
	t.Cleanup(server.Close)
	if g.at, err = url.Parse(server.URL); err != nil {
		t.Fatalf("reading where the gate of %s is: %v", a.name(), err)
	}
	g.through = &httputil.ReverseProxy{
		Rewrite:  func(r *httputil.ProxyRequest) { r.SetURL(g.at) },
		ErrorLog: log.New(io.Discard, "", 0), // A browser that leaves is no news.
	}
	a.gate.Store(g)
}

// appService is the service as a gate sees it. It is what ships, and remembers which session each code opened.
type appService struct {
	*appgate.Remote
	g *appGate
}

// Redeem trades a code.
func (s appService) Redeem(ctx context.Context, tool appgate.Tool, code, verifier, nonce string) (sessionID, idToken string, err error) {
	s.g.a.w.secret("the verifier of a gate", verifier)
	sessionID, idToken, err = s.Remote.Redeem(ctx, tool, code, verifier, nonce)
	if err != nil {
		return "", "", err
	}
	s.g.a.w.secret("the ID token of a gate", idToken)
	s.g.mu.Lock()
	defer s.g.mu.Unlock()
	s.g.opened[code] = sessionID
	return sessionID, idToken, nil
}

// openedBy is the session a code opened, and empty where the gate did not trade it.
func (g *appGate) openedBy(code string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.opened[code]
}

// ServeHTTP is the proxy. It tells the gate which network the browser is in, whatever the browser says of that, and
// hands on to the tool what the gate lets through.
func (g *appGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Set(appGateNetwork, r.Header.Get(appNetworkHeader))
	r.Header.Del(appNetworkHeader)
	if strings.HasPrefix(r.URL.Path, "/.gate/") {
		g.through.ServeHTTP(w, r)
		return
	}
	ask, err := http.NewRequestWithContext(r.Context(), http.MethodGet, g.at.JoinPath("check", g.a.slug).String(), http.NoBody)
	if err != nil {
		http.Error(w, "The gate cannot be asked.", http.StatusBadGateway)
		return
	}
	ask.Header = r.Header.Clone()
	ask.Header.Set("X-Forwarded-Method", r.Method)
	ask.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
	says, err := g.asks.Do(ask)
	if err != nil {
		http.Error(w, "The gate does not answer.", http.StatusBadGateway)
		return
	}
	defer func() { _ = says.Body.Close() }()
	if says.StatusCode != http.StatusOK {
		for _, name := range []string{"Location", "Content-Type"} {
			if value := says.Header.Get(name); value != "" {
				w.Header().Set(name, value)
			}
		}
		w.WriteHeader(says.StatusCode)
		_, _ = io.Copy(w, says.Body) // What can fail is the connection, and then nobody is left to tell.
		return
	}
	for _, name := range []string{appHeaders.User, appHeaders.Name, appHeaders.Address, appHeaders.Role} {
		r.Header.Set(name, says.Header.Get(name))
	}
	g.tool(w, r)
}

// tool shows whom the headers name, and asks nobody whether they are true.
func (g *appGate) tool(w http.ResponseWriter, r *http.Request) {
	g.reached.Add(1)
	_ = appShows(w, r, appShown{ // What can fail is the connection.
		User: r.Header.Get(appHeaders.User), Name: r.Header.Get(appHeaders.Name),
		Address: r.Header.Get(appHeaders.Address), Role: r.Header.Get(appHeaders.Role),
	})
}
