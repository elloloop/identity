package appgate

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"go.uber.org/zap"
)

// Where a gate answers. The proxy asks at askPath, on its own network only. Everything below ownPath it hands on from
// the tool's own address, so that the cookies are the tool's.
const (
	askPath     = "/check/"
	ownPath     = "/.gate/"
	healthPath  = "/healthz"
	startWord   = "/start"
	backWord    = "/back"
	signOutWord = "/sign-out"
)

// The cookies a gate sets on a tool's own host. The prefix makes a browser take them only over https and from that very
// host, so another tool's page can set none.
const (
	insideCookie  = "__Host-gate"
	browserCookie = "__Host-gate-browser"
	idTokenCookie = "__Host-gate-id" //nolint:gosec // G101: the name of a cookie, not a credential.
)

// Gate answers for a set of tools.
type Gate struct {
	config   Config
	tools    map[string]Tool
	seal     sealer
	identity Identity
	answers  *answers
	log      *zap.Logger
	now      func() int64
}

// New returns a gate. key is the 32 bytes that seal what browsers carry, and now tells the time in milliseconds.
func New(config Config, key []byte, identity Identity, log *zap.Logger, now func() int64) (*Gate, error) {
	seal, err := newSealer(key)
	if err != nil {
		return nil, fmt.Errorf("making a gate: %w", err)
	}
	tools := make(map[string]Tool, len(config.Tools))
	for _, tool := range config.Tools {
		tools[tool.Name] = tool
	}
	return &Gate{
		config: config, tools: tools, seal: seal, identity: identity, answers: newAnswers(identity, log), log: log, now: now,
	}, nil
}

// Handler returns what answers at every address of a gate.
func (g *Gate) Handler() http.Handler {
	mux := http.NewServeMux()
	// Nobody is asked for this one, so an outage of the identity service restarts no gate.
	mux.HandleFunc(healthPath, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// A proxy may ask with the method of the request in hand.
	mux.HandleFunc(askPath+"{tool}", g.known(g.ask))
	mux.HandleFunc("GET "+ownPath+"{tool}"+startWord, g.known(g.start))
	mux.HandleFunc("GET "+ownPath+"{tool}"+backWord, g.known(g.back))
	mux.HandleFunc("GET "+ownPath+"{tool}"+signOutWord, g.known(g.signOut))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

// known lets a request on to one of the gate's tools. Any other is answered 404, which every proxy takes for no.
func (g *Gate) known(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := g.tools[r.PathValue("tool")]; !ok {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// ask answers the proxy about one request: 200 with who it is, or no.
func (g *Gate) ask(w http.ResponseWriter, r *http.Request) {
	tool, now := g.tools[r.PathValue("tool")], g.now()
	inside, ok := g.insideOf(r, tool, now)
	if !ok {
		g.signInFirst(w, r, tool)
		return
	}
	network, ok := g.networkOf(r, tool)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	found, ok := g.answers.about(r.Context(), tool, inside, network, now)
	switch {
	case !ok:
		w.WriteHeader(http.StatusServiceUnavailable)
	case !found.Open:
		g.signInFirst(w, r, tool)
	default:
		tellTool(w.Header(), tool.Headers, found)
		w.WriteHeader(http.StatusOK)
	}
}

// insideOf returns who the browser's cookie says is inside a tool. It says nothing of whether they still may be.
func (g *Gate) insideOf(r *http.Request, tool Tool, nowMs int64) (inside answer, ok bool) {
	cookie, err := r.Cookie(insideCookie)
	if err != nil || !g.seal.open(insideUse, tool.Name, cookie.Value, &inside) || inside.ExpiresAtMs <= nowMs {
		return answer{}, false
	}
	return inside, true
}

// networkOf returns the address a request came from, as the proxy says it. A proxy that does not say one address is set
// up wrong, which the log tells: the identity service would else judge a company's rule about networks without one.
func (g *Gate) networkOf(r *http.Request, tool Tool) (network string, ok bool) {
	if sent := r.Header.Values(g.config.NetworkHeader); len(sent) == 1 {
		address, err := netip.ParseAddr(sent[0])
		if err == nil && address.Zone() == "" {
			return address.Unmap().String(), true
		}
	}
	g.log.Error("proxy_tells_no_network", zap.String("tool", tool.Name), zap.String("header", g.config.NetworkHeader))
	return "", false
}

// tellTool writes who is there into the headers the tool reads. Every header that the tool names is written, an empty
// one too, so that the proxy puts it over whatever a browser sent under that name.
func tellTool(h http.Header, names Headers, inside answer) {
	for _, header := range []struct{ name, value string }{
		{names.User, inside.UserID}, {names.Name, inside.Name}, {names.Address, inside.Address}, {names.Role, inside.Role},
	} {
		if header.name != "" {
			h.Set(header.name, strings.Map(withoutControl, header.value))
		}
	}
}

// withoutControl takes the control characters out of a text and leaves accents as they are.
func withoutControl(r rune) rune {
	if unicode.IsControl(r) {
		return -1
	}
	return r
}

// signInFirst answers a request of somebody who is not inside.
func (g *Gate) signInFirst(w http.ResponseWriter, r *http.Request, tool Tool) {
	// A page's own script cannot follow an address to the sign-in, and would be shown that page as data.
	if !madeByHuman(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	back := "/"
	if methodInHand(r) == http.MethodGet {
		back = goodBack(r.Header.Get("X-Forwarded-Uri"))
	}
	status := http.StatusUnauthorized
	if tool.Redirects {
		status = http.StatusFound
	}
	sendTo(w, tool.Origin+ownPath+tool.Name+startWord+"?back="+url.QueryEscape(back), status)
}

// madeByHuman says whether a request opens a page, which a browser says itself. One too old to say so asks for HTML.
func madeByHuman(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// methodInHand returns the method of the request that the proxy asks about. A proxy that does not name it asks with it.
func methodInHand(r *http.Request) string {
	if method := r.Header.Get("X-Forwarded-Method"); method != "" {
		return method
	}
	return r.Method
}

// sendTo answers with an address and no page.
func sendTo(w http.ResponseWriter, address string, status int) {
	w.Header().Set("Location", address)
	w.WriteHeader(status)
}
