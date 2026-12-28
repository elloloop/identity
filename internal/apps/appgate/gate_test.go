package appgate

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func TestNew(t *testing.T) {
	t.Parallel()
	clock := newGateClock()
	service := &gateFake{clock: clock}
	gate, err := New(gateConfig(), gateKey(1), service, zap.NewNop(), clock.now)
	require.NoError(t, err)
	assert.Len(t, gate.tools, 2)
	assert.Equal(t, "https://wiki.example.com", gate.tools["wiki"].Origin)

	for _, key := range [][]byte{nil, gateKey(1)[:31], append(gateKey(1), 1)} {
		gate, err := New(gateConfig(), key, service, zap.NewNop(), clock.now)
		require.Error(t, err, "%d bytes", len(key))
		assert.Nil(t, gate)
	}
}

func TestHandler(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		method, target string
		status         int
	}{
		"its health":              {http.MethodGet, "/healthz", http.StatusOK},
		"asked by GET":            {http.MethodGet, "/check/reports", http.StatusUnauthorized},
		"asked by POST":           {http.MethodPost, "/check/reports", http.StatusUnauthorized},
		"asked by DELETE":         {http.MethodDelete, "/check/reports", http.StatusUnauthorized},
		"start":                   {http.MethodGet, "/.gate/reports/start", http.StatusFound},
		"back":                    {http.MethodGet, "/.gate/reports/back", http.StatusBadRequest},
		"sign out":                {http.MethodGet, "/.gate/reports/sign-out", http.StatusOK},
		"a POST to start":         {http.MethodPost, "/.gate/reports/start", http.StatusMethodNotAllowed},
		"a POST to sign out":      {http.MethodPost, "/.gate/reports/sign-out", http.StatusMethodNotAllowed},
		"asked about no tool":     {http.MethodGet, "/check/", http.StatusNotFound},
		"asked about another":     {http.MethodGet, "/check/games", http.StatusNotFound},
		"another tool's start":    {http.MethodGet, "/.gate/games/start", http.StatusNotFound},
		"another tool's back":     {http.MethodGet, "/.gate/games/back", http.StatusNotFound},
		"another tool's sign-out": {http.MethodGet, "/.gate/games/sign-out", http.StatusNotFound},
		"another word":            {http.MethodGet, "/.gate/reports/stop", http.StatusNotFound},
		"the front":               {http.MethodGet, "/", http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newGateBench(t).send(tt.method, tt.target)
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			assert.Equal(t, "no-referrer", w.Header().Get("Referrer-Policy"))
		})
	}

	t.Run("it is well while the service is away", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.goes(errGateAway)
		assert.Equal(t, http.StatusOK, b.send(http.MethodGet, "/healthz").Code)
		assert.Zero(t, b.service.asks())
		assert.Empty(t, b.logs.All())
	})
}

func TestAsk(t *testing.T) {
	t.Parallel()
	const (
		page  = "/sales?from=1"
		start = "https://reports.example.com/.gate/reports/start?back=%2Fsales%3Ffrom%3D1"
	)
	// signsInFirst wants the browser to be sent to sign in, and the tool to be told nothing.
	signsInFirst := func(t *testing.T, b *gateBench, cookies ...*http.Cookie) {
		t.Helper()
		w := b.send(http.MethodGet, "/check/reports", gateOpens(page), gateWith(cookies...))
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, start, w.Header().Get("Location"))
		assert.NotContains(t, w.Header(), "X-User")
	}

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		signsInFirst(t, b)
		assert.Zero(t, b.service.asks())
		assert.Empty(t, b.logs.All())
	})

	t.Run("somebody, until the answer is no", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		cookie := b.cookie(t, "reports", b.service.opens("s1", b.clock.in(time.Hour)))
		for range 3 {
			w := b.send(http.MethodPost, "/check/reports", gateWith(cookie))
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, "user-of-s1", w.Header().Get("X-User"))
			assert.Equal(t, "Zoë Example", w.Header().Get("X-Name"))
			assert.Equal(t, "zoe@acme.example", w.Header().Get("X-Email"))
			assert.Equal(t, "Editor", w.Header().Get("X-Role"))
		}
		assert.Equal(t, 1, b.service.asks())
		assert.Empty(t, b.logs.All(), "nothing changed")

		b.service.ends("s1")
		b.clock.pass(time.Minute)
		signsInFirst(t, b, cookie)
		signsInFirst(t, b, cookie)
		line := b.onlyLine(t, zapcore.InfoLevel, "app_session_closed")
		assert.Equal(t, map[string]any{"tool": "reports", "app_session_id": "s1", "user_id": "user-of-s1"}, line.ContextMap())
	})

	t.Run("a cookie that is not to be believed", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		who := b.service.opens("s1", b.clock.in(time.Hour))
		over := b.cookie(t, "reports", b.service.opens("s2", b.clock.in(-time.Minute)))
		anothers := b.cookie(t, "wiki", who)
		changed := b.cookie(t, "reports", who) //nolint:gosec // G124: what a test's own browser brings, which no page sets.
		changed.Value = changed.Value[:len(changed.Value)-4] + "AAAA"
		empty := &http.Cookie{Name: insideCookie} //nolint:gosec // G124: what a test's own browser brings, which no page sets.
		text, err := b.gate.seal.seal(startedUse, "reports", who)
		require.NoError(t, err)
		for name, cookie := range map[string]*http.Cookie{
			"ended a minute ago": over, "of another tool": anothers, "changed": changed, "empty": empty,
			"sealed for another use": {Name: insideCookie, Value: text}, //nolint:gosec // G124: what a test's own browser brings, which no page sets.
		} {
			t.Run(name, func(t *testing.T) { signsInFirst(t, b, cookie) })
		}
		assert.Zero(t, b.service.asks())
		assert.Empty(t, b.logs.All())
	})

	for name, sent := range map[string][]string{
		"no network":              nil,
		"an empty one":            {""},
		"two":                     {gateDesk, gateCafe},
		"two in one":              {gateDesk + ", " + gateCafe},
		"one with a port":         {gateDesk + ":4711"},
		"one of this wire alone":  {"fe80::1%eth0"},
		"a name and no address":   {"desk.acme.example"},
		"a whole range":           {"203.0.113.0/24"},
		"an address and a letter": {gateDesk + "x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newGateBench(t)
			cookie := b.cookie(t, "reports", b.service.opens("s1", b.clock.in(time.Hour)))
			w := b.send(http.MethodGet, "/check/reports", gateOpens(page), gateWith(cookie), func(r *http.Request) { r.Header["X-Real-Ip"] = sent })
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.NotContains(t, w.Header(), "X-User")
			assert.Zero(t, b.service.asks())
			line := b.onlyLine(t, zapcore.ErrorLevel, "proxy_tells_no_network")
			assert.Equal(t, map[string]any{"tool": "reports", "header": "X-Real-Ip"}, line.ContextMap())
		})
	}

	t.Run("one network is one, however it is written", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.refusesFrom(gateDesk)
		cookie := b.cookie(t, "reports", b.service.opens("s1", b.clock.in(time.Hour)))
		w := b.send(http.MethodGet, "/check/reports", gateOpens(page), gateWith(cookie), gateHeader("X-Real-Ip", "::ffff:"+gateDesk))
		assert.Equal(t, http.StatusFound, w.Code)
	})

	t.Run("the service is away, with a last answer and without one", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		long := b.cookie(t, "reports", b.service.opens("s1", b.clock.in(time.Hour)))
		// It ends sooner now than when the cookie was made.
		b.service.opens("s1", b.clock.in(10*time.Minute))
		require.Equal(t, http.StatusOK, b.send(http.MethodGet, "/check/reports", gateWith(long)).Code)

		b.service.goes(errGateAway)
		b.clock.pass(time.Minute)
		w := b.send(http.MethodGet, "/check/reports", gateWith(long))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "user-of-s1", w.Header().Get("X-User"))

		b.clock.pass(9 * time.Minute)
		w = b.send(http.MethodGet, "/check/reports", gateOpens(page), gateWith(long))
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Empty(t, w.Header().Get("Location"))
		assert.NotContains(t, w.Header(), "X-User")
	})
}

func TestTellTool(t *testing.T) {
	t.Parallel()
	who := answer{UserID: "u1", Name: "Zoë Example", Address: "zoe@acme.example", Role: "Editor"}
	all := gateConfig().Tools[0].Headers

	t.Run("all", func(t *testing.T) {
		t.Parallel()
		h := http.Header{}
		tellTool(h, all, who)
		assert.Equal(t, http.Header{
			"X-User": {"u1"}, "X-Name": {"Zoë Example"}, "X-Email": {"zoe@acme.example"}, "X-Role": {"Editor"},
		}, h)
	})

	t.Run("no address", func(t *testing.T) {
		t.Parallel()
		h := http.Header{}
		tellTool(h, all, answer{UserID: "u1"})
		assert.Equal(t, http.Header{"X-User": {"u1"}, "X-Name": {""}, "X-Email": {""}, "X-Role": {""}}, h, "an empty one is written too")
	})

	t.Run("a name with a line break in it", func(t *testing.T) {
		t.Parallel()
		h := http.Header{}
		tellTool(h, Headers{Name: "X-Name"}, answer{Name: "Zoë\r\nX-Role: \tAdmin\x00\x7f\u0085"})
		assert.Equal(t, http.Header{"X-Name": {"ZoëX-Role: Admin"}}, h)
	})

	t.Run("a header that is not named is not sent", func(t *testing.T) {
		t.Parallel()
		h := http.Header{}
		tellTool(h, Headers{Address: "remote-email"}, who)
		assert.Equal(t, http.Header{"Remote-Email": {"zoe@acme.example"}}, h)
	})
}

func TestSignInFirst(t *testing.T) {
	t.Parallel()
	const (
		reports = "https://reports.example.com/.gate/reports/start?back="
		wiki    = "https://wiki.example.com/.gate/wiki/start?back="
	)
	type change = func(r *http.Request)
	for name, tt := range map[string]struct {
		tool, method string
		changes      []change
		status       int
		location     string
	}{
		"a page": {
			changes: []change{gateOpens("/sales?from=1&to=2")},
			status:  http.StatusFound, location: reports + "%2Fsales%3Ffrom%3D1%26to%3D2",
		},
		"a page in a browser that does not say so": {
			changes: []change{gateOpens("/sales"), gateHeader("Sec-Fetch-Mode", ""), gateHeader("Accept", "text/html,*/*;q=0.8")},
			status:  http.StatusFound, location: reports + "%2Fsales",
		},
		"a page of which the proxy says no address": {
			changes: []change{gateOpens("")}, status: http.StatusFound, location: reports + "%2F",
		},
		"the gate's own page": {
			changes: []change{gateOpens("/.gate/reports/start?back=%2F")}, status: http.StatusFound, location: reports + "%2F",
		},
		"a script": {
			changes: []change{gateOpens("/api/sales"), gateHeader("Sec-Fetch-Mode", "cors"), gateHeader("Accept", "text/html")},
			status:  http.StatusUnauthorized,
		},
		"a script in a browser that does not say so": {
			changes: []change{gateOpens("/api/sales"), gateHeader("Sec-Fetch-Mode", ""), gateHeader("Accept", "*/*")},
			status:  http.StatusUnauthorized,
		},
		"an image": {
			changes: []change{gateOpens("/logo.png"), gateHeader("Sec-Fetch-Mode", "no-cors"), gateHeader("Accept", "image/*")},
			status:  http.StatusUnauthorized,
		},
		"nothing is said": {status: http.StatusUnauthorized},
		"a POST": {
			changes: []change{gateOpens("/sales/new"), gateHeader("X-Forwarded-Method", http.MethodPost)},
			status:  http.StatusFound, location: reports + "%2F",
		},
		"a POST that the proxy asks about by its own method": {
			method:  http.MethodPost,
			changes: []change{gateOpens("/sales/new"), gateHeader("X-Forwarded-Method", "")},
			status:  http.StatusFound, location: reports + "%2F",
		},
		"a proxy that takes no redirect": {
			tool: "wiki", changes: []change{gateOpens("/sales")}, status: http.StatusUnauthorized, location: wiki + "%2Fsales",
		},
		"a script behind a proxy that takes no redirect": {
			tool: "wiki", changes: []change{gateOpens("/sales"), gateHeader("Sec-Fetch-Mode", "cors")}, status: http.StatusUnauthorized,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tool, method := "reports", http.MethodGet
			if tt.tool != "" {
				tool = tt.tool
			}
			if tt.method != "" {
				method = tt.method
			}
			w := newGateBench(t).send(method, askPath+tool, tt.changes...)
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, tt.location, w.Header().Get("Location"))
			assert.Empty(t, w.Body.String())
		})
	}
}
