package appgate

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// gateCookieIs wants a cookie to be set as every one of a gate is, to last so many seconds.
func gateCookieIs(t *testing.T, cookie *http.Cookie, seconds int) {
	t.Helper()
	require.NotNil(t, cookie)
	assert.NotEmpty(t, cookie.Value)
	assert.True(t, cookie.Secure)
	assert.True(t, cookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
	assert.Equal(t, "/", cookie.Path)
	assert.Empty(t, cookie.Domain)
	assert.Equal(t, seconds, cookie.MaxAge)
}

// gatePageIs wants an answer to be a page that says one sentence and sets no cookie.
func gatePageIs(t *testing.T, w *httptest.ResponseRecorder, status int, sentence string) {
	t.Helper()
	assert.Equal(t, status, w.Code)
	assert.Contains(t, w.Body.String(), "<h1>"+sentence+"</h1>")
	assert.Empty(t, w.Header().Get("Location"))
	assert.Empty(t, w.Header().Values("Set-Cookie"))
}

func TestStart(t *testing.T) {
	t.Parallel()

	t.Run("where the browser is sent, and what it is given", func(t *testing.T) {
		t.Parallel()
		clock := newGateClock()
		reports, wiki := gateTools()
		s := newGateStandIn(t, clock, reports, wiki)
		gate, err := New(s.config(), gateKey(1), s.remote(), zap.NewNop(), clock.now)
		require.NoError(t, err)
		w := (&gateBench{gate: gate}).send(http.MethodGet, "/.gate/reports/start?back=%2Fsales")
		require.Equal(t, http.StatusFound, w.Code)
		assert.Empty(t, w.Body.String())

		at, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		query := at.Query()
		assert.Equal(t, "oidc_reports", query.Get("client_id"))
		assert.Equal(t, "S256", query.Get("code_challenge_method"))
		assert.Len(t, query.Get("code_challenge"), 43)
		assert.Equal(t, []string{"openid", "profile", "email"}, strings.Fields(query.Get("scope")))
		assert.LessOrEqual(t, len(query.Get("state")), 1024)

		var begun started
		require.True(t, gate.seal.open(startedUse, "reports", query.Get("state"), &begun))
		assert.Equal(t, query.Get("code_challenge"), digest(begun.Verifier))
		assert.GreaterOrEqual(t, len(begun.Verifier), 43, "the least the standard takes")
		assert.Equal(t, query.Get("nonce"), begun.Nonce)
		assert.Equal(t, "/sales", begun.Back)
		assert.Equal(t, clock.in(signInLasts), begun.ExpiresAt)

		browser := gateSet(t, w, browserCookie)
		gateCookieIs(t, browser, 900)
		assert.Equal(t, digest(browser.Value), begun.Browser)
	})

	t.Run("two tabs both come back", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		first, browser := b.begins(t, "reports", "/one")
		second, again := b.begins(t, "reports", "/two", gateWith(browser))
		assert.Equal(t, browser.Value, again.Value)
		for session, tab := range map[string]struct{ address, back string }{"s1": {first, "/one"}, "s2": {second, "/two"}} {
			b.service.opens(session, b.clock.in(time.Hour))
			w := b.comesBack(t, "reports", tab.address, url.Values{"code": {b.service.signsIn(t, tab.address, session)}}, gateWith(again))
			assert.Equal(t, http.StatusFound, w.Code)
			assert.Equal(t, "https://reports.example.com"+tab.back, w.Header().Get("Location"))
		}
	})

	t.Run("two browsers are told apart", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		first, one := b.begins(t, "reports", "/")
		second, other := b.begins(t, "reports", "/")
		assert.NotEqual(t, one.Value, other.Value)
		assert.NotEqual(t, first, second)
	})

	for name, back := range map[string]string{
		"a long back": "/" + strings.Repeat("a", maxBackBytes), "a back to another host": "https://games.example.com/", "no back": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newGateBench(t)
			b.service.opens("s1", b.clock.in(time.Hour))
			address, browser := b.begins(t, "reports", back)
			w := b.comesBack(t, "reports", address, url.Values{"code": {b.service.signsIn(t, address, "s1")}}, gateWith(browser))
			assert.Equal(t, "https://reports.example.com/", w.Header().Get("Location"))
		})
	}

	t.Run("the service is away", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.goes(errGateAway)
		gatePageIs(t, b.send(http.MethodGet, "/.gate/reports/start"), http.StatusServiceUnavailable, saysAway)
		b.onlyLine(t, zapcore.WarnLevel, "sign_in_not_started")
	})
}

// TestDigest is the example of RFC 7636.
func TestDigest(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", digest("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
}

func TestGoodBack(t *testing.T) {
	t.Parallel()
	longest := "/" + strings.Repeat("a", maxBackBytes-1)
	for raw, want := range map[string]string{
		"/":                                "/",
		"/sales?from=1&to=2":               "/sales?from=1&to=2",
		"/caf%C3%A9/":                      "/caf%C3%A9/",
		"/go?to=https://games.example.com": "/go?to=https://games.example.com",
		"/.gates":                          "/.gates",
		"/a/.gate/b":                       "/a/.gate/b",
		longest:                            longest,

		"":                            "/",
		longest + "a":                 "/",
		"sales":                       "/",
		"//games.example.com":         "/",
		`/\games.example.com`:         "/",
		`\\games.example.com`:         "/",
		"https://games.example.com/":  "/",
		"javascript:alert(1)":         "/",
		"/.gate":                      "/",
		"/.gate/":                     "/",
		"/.gate/reports/start?back=/": "/",
		"/%2Egate/reports/sign-out":   "/",
		"/a/../.gate/reports/start":   "/",
		"/./.gate/reports/start":      "/",
		"/sales\r\nSet-Cookie: a=b":   "/",
		"/sales\x00":                  "/",
		"/sales today":                "/",
		"/café":                       "/",
		`/"sales"`:                    "/",
		"/%zz":                        "/",
	} {
		assert.Equal(t, want, goodBack(raw), "%q", raw)
	}
}

func FuzzGoodBack(f *testing.F) {
	for _, raw := range []string{"", "/", "//a", "/a?b=c", `/\a`, "/.gate/reports/start", "/%2e%67ate/", "/a/..//b"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		good := goodBack(raw)
		if good != raw && good != "/" {
			t.Fatalf("%q became another address, %q", raw, good)
		}
		at, err := url.Parse("https://reports.example.com" + good)
		if err != nil || at.Host != "reports.example.com" {
			t.Fatalf("%q leads out of the tool", raw)
		}
	})
}

func TestBack(t *testing.T) {
	t.Parallel()

	t.Run("in, and the headers of the cookies", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		who := b.service.opens("s1", b.clock.in(time.Hour)-1)
		address, browser := b.begins(t, "reports", "/sales?from=1")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}, "iss": {"https://login.example.com/oidc"}}
		w := b.comesBack(t, "reports", address, code, gateWith(browser))
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "https://reports.example.com/sales?from=1", w.Header().Get("Location"))

		inside, idToken := gateSet(t, w, insideCookie), gateSet(t, w, idTokenCookie)
		gateCookieIs(t, inside, 3600)
		gateCookieIs(t, idToken, 3600)
		var held answer
		require.True(t, b.gate.seal.open(insideUse, "reports", inside.Value, &held))
		assert.Equal(t, who, held)
		var token string
		require.True(t, b.gate.seal.open(idTokenUse, "reports", idToken.Value, &token))
		assert.Equal(t, "id-token-of-s1", token)

		line := b.onlyLine(t, zapcore.InfoLevel, "tool_opened")
		assert.Equal(t, map[string]any{"tool": "reports", "app_session_id": "s1", "user_id": "user-of-s1"}, line.ContextMap())
		assert.Equal(t, http.StatusOK, b.send(http.MethodGet, "/check/reports", gateWith(inside)).Code)
		assert.Equal(t, 1, b.service.asks(), "the answer of the sign-in is used")
	})

	t.Run("whoever did not begin it does not get in", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		address, browser := b.begins(t, "reports", "/")
		_, other := b.begins(t, "reports", "/")
		code := b.service.signsIn(t, address, "s1")
		changed, err := url.Parse(address)
		require.NoError(t, err)
		query := changed.Query()
		query.Set("state", query.Get("state")[1:])
		changed.RawQuery = query.Encode()
		elsewhere := url.Values{"code": {code}, "iss": {"https://login.example.com"}}
		nobody := url.Values{"code": {code}, "iss": {""}}

		for name, w := range map[string]*httptest.ResponseRecorder{
			"another browser":           b.comesBack(t, "reports", address, url.Values{"code": {code}}, gateWith(other)),
			"a browser with no cookie":  b.comesBack(t, "reports", address, url.Values{"code": {code}}),
			"a state of another tool":   b.comesBack(t, "wiki", address, url.Values{"code": {code}}, gateWith(browser)),
			"a changed state":           b.comesBack(t, "reports", changed.String(), url.Values{"code": {code}}, gateWith(browser)),
			"no state":                  b.send(http.MethodGet, "/.gate/reports/back?code="+code, gateWith(browser)),
			"an error and no state":     b.send(http.MethodGet, "/.gate/reports/back?error=access_denied", gateWith(browser)),
			"from another issuer":       b.comesBack(t, "reports", address, elsewhere, gateWith(browser)),
			"from an issuer of no name": b.comesBack(t, "reports", address, nobody, gateWith(browser)),
		} {
			t.Run(name, func(t *testing.T) { gatePageIs(t, w, http.StatusBadRequest, saysOver) })
		}
		assert.Zero(t, b.service.asks())
		w := b.comesBack(t, "reports", address, url.Values{"code": {code}}, gateWith(browser))
		assert.Equal(t, http.StatusFound, w.Code, "none of them spent the code")
	})

	t.Run("over", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		b.clock.pass(signInLasts)
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusBadRequest, saysOver)
		b.clock.pass(-time.Millisecond)
		assert.Equal(t, http.StatusFound, b.comesBack(t, "reports", address, code, gateWith(browser)).Code)
	})

	t.Run("the code is spent", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		require.Equal(t, http.StatusFound, b.comesBack(t, "reports", address, code, gateWith(browser)).Code)
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusBadRequest, saysOver)
	})

	t.Run("not open", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusForbidden, saysNotOpened)
		line := b.onlyLine(t, zapcore.InfoLevel, "tool_not_opened")
		assert.Equal(t, "s1", line.ContextMap()["app_session_id"])
	})

	t.Run("open, and past its end by this clock", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.now())
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusForbidden, saysNotOpened)
	})

	for name, tt := range map[string]struct {
		code     string
		status   int
		sentence string
		level    zapcore.Level
		says     string
	}{
		"denied": {"access_denied", http.StatusForbidden, saysNotOpened, zapcore.InfoLevel, "tool_not_opened"},
		"broken": {"server_error", http.StatusBadGateway, saysFailed, zapcore.ErrorLevel, "sign_in_failed"},
		"empty":  {"", http.StatusBadGateway, saysFailed, zapcore.ErrorLevel, "sign_in_failed"},
	} {
		t.Run("an error of the protocol: "+name, func(t *testing.T) {
			t.Parallel()
			b := newGateBench(t)
			address, browser := b.begins(t, "reports", "/")
			gatePageIs(t, b.comesBack(t, "reports", address, url.Values{"error": {tt.code}}, gateWith(browser)), tt.status, tt.sentence)
			line := b.onlyLine(t, tt.level, tt.says)
			assert.Contains(t, line.ContextMap()["error"], tt.code)
		})
	}

	t.Run("an error in words of its own is not repeated", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		address, browser := b.begins(t, "reports", "/")
		sent := url.Values{"error": {"<b>pay here</b>"}, "error_description": {"pay here"}}
		w := b.comesBack(t, "reports", address, sent, gateWith(browser))
		gatePageIs(t, w, http.StatusBadGateway, saysFailed)
		assert.NotContains(t, w.Body.String(), "pay here")
		assert.NotContains(t, b.onlyLine(t, zapcore.ErrorLevel, "sign_in_failed").ContextMap()["error"], "pay here")
	})

	t.Run("without the network the code is kept", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		w := b.comesBack(t, "reports", address, code, gateWith(browser), gateHeader("X-Real-Ip", ""))
		gatePageIs(t, w, http.StatusInternalServerError, saysSetWrong)
		b.onlyLine(t, zapcore.ErrorLevel, "proxy_tells_no_network")
		assert.Equal(t, http.StatusFound, b.comesBack(t, "reports", address, code, gateWith(browser)).Code)
	})

	t.Run("the service is away when the code is traded", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		address, browser := b.begins(t, "reports", "/")
		b.service.goes(errAway)
		w := b.comesBack(t, "reports", address, url.Values{"code": {"a code"}}, gateWith(browser))
		gatePageIs(t, w, http.StatusServiceUnavailable, saysAway)
		b.onlyLine(t, zapcore.WarnLevel, "sign_in_failed")
	})

	t.Run("the service is away right after", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		b.service.before = func(context.Context) { b.service.goes(errGateAway) }
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, "s1")}}
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusServiceUnavailable, saysAway)
	})

	t.Run("more than a cookie holds", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		// The id token of the bench names the session, so the one is too long with the other.
		session := strings.Repeat("s", maxSealedBytes)
		b.service.opens(session, b.clock.in(time.Hour))
		address, browser := b.begins(t, "reports", "/")
		code := url.Values{"code": {b.service.signsIn(t, address, session)}}
		gatePageIs(t, b.comesBack(t, "reports", address, code, gateWith(browser)), http.StatusInternalServerError, saysFailed)
		b.onlyLine(t, zapcore.ErrorLevel, "sign_in_failed")
	})
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	const page = "/.gate/reports/sign-out"
	here := gateHeader("Sec-Fetch-Site", "same-origin")
	// goneFrom wants both cookies to be taken away.
	goneFrom := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		for _, name := range []string{insideCookie, idTokenCookie} {
			cookie := gateSet(t, w, name)
			require.NotNil(t, cookie, name)
			assert.Empty(t, cookie.Value)
			assert.Negative(t, cookie.MaxAge)
			assert.True(t, cookie.Secure, "a browser takes nothing else under this name")
			assert.Equal(t, "/", cookie.Path)
		}
	}

	t.Run("the next request is asked to sign in, with the old cookie put back too", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		inside, idToken := b.enters(t, "s1")
		w := b.send(http.MethodGet, page, here, gateWith(inside, idToken))
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "https://login.example.com/sign-out?client_id=oidc_reports&id_token_hint=id-token-of-s1", w.Header().Get("Location"))
		goneFrom(t, w)

		asked := b.service.asks()
		for _, network := range []string{gateDesk, gateCafe} {
			w = b.send(http.MethodGet, "/check/reports", gateOpens("/"), gateWith(inside), gateHeader("X-Real-Ip", network))
			assert.Equal(t, http.StatusFound, w.Code)
			assert.NotContains(t, w.Header(), "X-User")
		}
		assert.Equal(t, asked, b.service.asks())
		lines := b.logs.FilterMessage("app_session_left").All()
		require.Len(t, lines, 1)
		assert.Equal(t, map[string]any{"tool": "reports", "app_session_id": "s1", "user_id": "user-of-s1"}, lines[0].ContextMap())
	})

	t.Run("without an id token", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		inside, idToken := b.enters(t, "s1")
		for name, cookies := range map[string][]*http.Cookie{
			"none": {inside}, "a changed one": {inside, {Name: idTokenCookie, Value: idToken.Value[1:]}}, "nobody inside": nil, //nolint:gosec // G124: what a test's own browser brings, which no page sets.
		} {
			w := b.send(http.MethodGet, page, gateHeader("Sec-Fetch-Site", "none"), gateWith(cookies...))
			assert.Equal(t, http.StatusFound, w.Code, name)
			assert.Equal(t, "https://reports.example.com/", w.Header().Get("Location"), name)
			goneFrom(t, w)
		}
		assert.Equal(t, http.StatusUnauthorized, b.send(http.MethodGet, "/check/reports", gateWith(inside)).Code)
	})

	t.Run("from another site", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		inside, idToken := b.enters(t, "s1")
		for _, from := range []string{"cross-site", "same-site", ""} {
			w := b.send(http.MethodGet, page, gateHeader("Sec-Fetch-Site", from), gateWith(inside, idToken))
			gatePageIs(t, w, http.StatusOK, saysSignOut)
			assert.Contains(t, w.Body.String(), `<a href="https://reports.example.com/.gate/reports/sign-out">Sign out</a>`)
			assert.Equal(t, http.StatusOK, b.send(http.MethodGet, "/check/reports", gateWith(inside)).Code, "still inside")
		}
	})

	t.Run("the service is away", func(t *testing.T) {
		t.Parallel()
		b := newGateBench(t)
		b.service.opens("s1", b.clock.in(time.Hour))
		inside, idToken := b.enters(t, "s1")
		b.service.goes(errGateAway)
		w := b.send(http.MethodGet, page, here, gateWith(inside, idToken))
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), saysHalfOut)
		goneFrom(t, w)
		assert.Equal(t, http.StatusUnauthorized, b.send(http.MethodGet, "/check/reports", gateWith(inside)).Code)
		assert.Len(t, b.logs.FilterMessage("sign_out_not_finished").All(), 1)
	})
}

func TestSay(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	say(w, http.StatusForbidden, "One < two & three.", gateConfig().Tools[0])
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))

	body := w.Body.String()
	assert.Contains(t, body, "<h1>One &lt; two &amp; three.</h1>")
	assert.Contains(t, body, `<a href="https://reports.example.com/">Go to the tool</a>`)
	assert.NotContains(t, body, "Sign out")

	// The policy allows the style that is on the page and nothing else.
	_, rest, found := strings.Cut(body, "<style>")
	require.True(t, found)
	style, _, found := strings.Cut(rest, "</style>")
	require.True(t, found)
	sum := sha256.Sum256([]byte(style))
	assert.Equal(t, "default-src 'none'; style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", w.Header().Get("Content-Security-Policy"))
}

// TestSayNothingThatWasSent sends words to every page that a gate has, and looks for them there.
func TestSayNothingThatWasSent(t *testing.T) {
	t.Parallel()
	b := newGateBench(t)
	b.service.goes(errGateAway)
	const sent = "?back=%2Fpayhere&state=payhere&code=payhere&error=payhere&error_description=payhere&iss=payhere"
	for _, word := range []string{startWord, backWord, signOutWord} {
		w := b.send(http.MethodGet, "/.gate/reports"+word+sent, gateHeader("Referer", "https://games.example.com/payhere"))
		assert.NotEmpty(t, w.Body.String(), word)
		assert.NotContains(t, w.Body.String(), "payhere", word)
	}
}
