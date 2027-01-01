package apppages

import (
	"context"
	"errors"
	"html"
	"html/template"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// pagesCaptcha is a captcha as a host sets one.
var pagesCaptcha = Captcha{
	Provider: "turnstile", SiteKey: "site-key",
	Script: "https://check.example.com", Frame: "https://picture.example.com",
}

// pagesSettings answers with one captcha, or with fault.
type pagesSettings struct {
	captcha Captcha
	fault   error
	look    Look
}

func (s pagesSettings) Captcha(context.Context) (Captcha, error) { return s.captcha, s.fault }
func (s pagesSettings) Look(context.Context) Look                { return s.look }

// pagesAsk is a request whose answer says nothing of it.
func pagesAsk() *http.Request { return httptest.NewRequest(http.MethodGet, "/a/page", nil) }

// newPagesBench returns the pages and what they log.
func newPagesBench(settings pagesSettings) (*Pages, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.DebugLevel)
	return New(settings, zap.New(core)), logs
}

// pagesServe answers a request by the mux that the pages are on.
func pagesServe(p *Pages, r *http.Request) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	p.Mount(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func pagesGet(t *testing.T, p *Pages, address string) *httptest.ResponseRecorder {
	t.Helper()
	w := pagesServe(p, httptest.NewRequest(http.MethodGet, address, nil))
	require.Equal(t, http.StatusOK, w.Code)
	return w
}

// pagesHeaders checks what every page carries.
func pagesHeaders(t *testing.T, w *httptest.ResponseRecorder, policy, referrer string) {
	t.Helper()
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, []string{policy}, w.Header().Values("Content-Security-Policy"))
	assert.Equal(t, referrer, w.Header().Get("Referrer-Policy"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
}

var pagesScript = regexp.MustCompile(`<script[^>]*>`)

// pagesNonce returns the nonce of a page's one script.
func pagesNonce(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	opened := pagesScript.FindAllString(w.Body.String(), -1)
	require.Len(t, opened, 1)
	nonce, found := strings.CutPrefix(opened[0], `<script nonce="`)
	require.True(t, found, "a script runs by its nonce and is not loaded from anywhere")
	return strings.TrimSuffix(nonce, `">`)
}

var pagesField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)

// pagesForm returns where the one form of a page goes, and its hidden fields as a browser would send them.
func pagesForm(t *testing.T, body string) (action string, fields map[string]string) {
	t.Helper()
	forms := regexp.MustCompile(`<form class="actions" method="post" action="([^"]*)">`).FindAllStringSubmatch(body, -1)
	require.Len(t, forms, 1)
	fields = map[string]string{}
	for _, field := range pagesField.FindAllStringSubmatch(body, -1) {
		fields[html.UnescapeString(field[1])] = html.UnescapeString(field[2])
	}
	return html.UnescapeString(forms[0][1]), fields
}

func TestMount(t *testing.T) {
	t.Parallel()
	p, _ := newPagesBench(pagesSettings{})
	for path, title := range map[string]string{
		apps.SignInPath:    "Sign in",
		apps.SignedOutPath: "You are signed out",
		AppsPath:           "Your apps",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, pagesGet(t, p, path).Body.String(), "<title>"+title+"</title>")

			posted := pagesServe(p, httptest.NewRequest(http.MethodPost, path, strings.NewReader("a=b")))
			assert.Equal(t, http.StatusMethodNotAllowed, posted.Code)
			assert.Equal(t, http.MethodGet, posted.Header().Get("Allow"))

			under := pagesServe(p, httptest.NewRequest(http.MethodGet, path+"/more", nil))
			assert.Equal(t, http.StatusNotFound, under.Code)
		})
	}
}

// TestTheLook holds every page to the look of the project the request is for. What a setting says is text or an address
// in it, whatever it is.
func TestTheLook(t *testing.T) {
	t.Parallel()
	pages := map[string]func(*Pages, http.ResponseWriter, *http.Request){
		"sign in": (*Pages).signIn, "signed out": (*Pages).signedOut, "declined": (*Pages).Declined,
		"sign out": func(p *Pages, w http.ResponseWriter, r *http.Request) {
			p.AskSignOut(w, r, "/oidc/logout/confirm", apps.SignOutAsk{Ticket: "ticket-1"})
		},
		"post": func(p *Pages, w http.ResponseWriter, r *http.Request) {
			p.Post(w, r, apps.Post{Action: "https://wiki.example.com/acs", Field: "SAMLResponse", Value: "answer"})
		},
		"problem": func(p *Pages, w http.ResponseWriter, r *http.Request) {
			p.Problem(w, r, identity.Refuse(connect.CodeNotFound, refusal.AppRequestUnknown, "this request is over"))
		},
	}
	for name, show := range pages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			of := func(look Look) string {
				p, _ := newPagesBench(pagesSettings{look: look})
				w := httptest.NewRecorder()
				show(p, w, pagesAsk())
				assert.NotContains(t, w.Body.String(), "ZgotmplZ")
				return w.Body.String()
			}

			body := of(Look{Name: "Example", LogoURL: "https://cdn.example.com/mark.png?a=1&b=2", Color: "#12805c"})
			assert.Contains(t, body, tonesOf("#12805c"))
			assert.Contains(t, body, `<img class="mark" src="https://cdn.example.com/mark.png?a=1&amp;b=2" alt="" width="44" height="44" referrerpolicy="no-referrer">`)
			assert.Contains(t, body, `class="foot"><span>Example</span></footer>`)

			body = of(Look{LogoURL: "https://cdn.example.com/mark.png"})
			assert.Contains(t, body, `<div class="brand"><img class="mark" src="https://cdn.example.com/mark.png"`, "a mark needs no name")
			assert.NotContains(t, body, `class="glyph"`)

			body = of(Look{Name: "élan"})
			assert.Contains(t, body, tonesOf(""))
			assert.Contains(t, body, `<span class="badge" aria-hidden="true">É</span>`)
			assert.NotContains(t, body, "<img")

			body = of(Look{Name: `</title><script>alert(1)</script>`, LogoURL: `javascript:alert(1)`, Color: `}</style><script>alert(1)</script>`})
			assert.Contains(t, body, tonesOf(""))
			assert.NotContains(t, body, "<script>")
			assert.NotContains(t, body, "javascript:")
			assert.NotContains(t, of(Look{Name: "Example", LogoURL: `https://cdn.example.com/"onerror="alert(1)`}), `"onerror`)

			body = of(Look{})
			assert.Contains(t, body, tonesOf(""))
			assert.NotContains(t, body, `class="badge"`)
			assert.Contains(t, body, `class="foot"></footer>`)
		})
	}
}

func TestSignIn(t *testing.T) {
	t.Parallel()

	t.Run("its headers, and a script by its nonce alone", func(t *testing.T) {
		t.Parallel()
		p, logs := newPagesBench(pagesSettings{captcha: pagesCaptcha})
		w := pagesGet(t, p, apps.SignInPath)
		pagesHeaders(t, w, policyScript(pagesNonce(t, w), pagesCaptcha), noReferrer)
		assert.Contains(t, w.Body.String(), `data-captcha-provider="turnstile" data-captcha-key="site-key" data-captcha-script="https://check.example.com"`)
		assert.Contains(t, w.Body.String(), "<noscript>")
		assert.Zero(t, logs.Len())
	})

	t.Run("the request is nowhere in the page", func(t *testing.T) {
		t.Parallel()
		p, _ := newPagesBench(pagesSettings{})
		w := pagesGet(t, p, apps.SignInPath+"?request_id=request-of-an-app&state=one-time-word")
		assert.NotContains(t, w.Body.String(), "request-of-an-app")
		assert.NotContains(t, w.Body.String(), "one-time-word")
	})

	t.Run("a script the policy would stop is not named", func(t *testing.T) {
		t.Parallel()
		p, _ := newPagesBench(pagesSettings{captcha: Captcha{Provider: "turnstile", Script: "http://check.example.com"}})
		assert.Contains(t, pagesGet(t, p, apps.SignInPath).Body.String(), `data-captcha-provider="turnstile" data-captcha-key="" data-captcha-script=""`)
	})

	t.Run("settings that cannot be read", func(t *testing.T) {
		t.Parallel()
		p, logs := newPagesBench(pagesSettings{fault: errors.New("the settings are away")})
		w := pagesServe(p, httptest.NewRequest(http.MethodGet, apps.SignInPath, nil))
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Contains(t, w.Body.String(), somethingWrong)
		assert.NotContains(t, w.Body.String(), "the settings are away")
		assert.Equal(t, 1, logs.FilterLevelExact(zapcore.ErrorLevel).Len())
	})
}

func TestMyApps(t *testing.T) {
	t.Parallel()
	p, _ := newPagesBench(pagesSettings{captcha: pagesCaptcha})
	w := pagesGet(t, p, AppsPath)
	pagesHeaders(t, w, policyScript(pagesNonce(t, w), pagesCaptcha), noReferrer)
	assert.Contains(t, w.Header().Get("Content-Security-Policy"), "form-action 'none'")
	assert.Contains(t, w.Body.String(), "<title>Your apps</title>")
}

func TestScripted(t *testing.T) {
	t.Parallel()
	const script = template.JS("asks('<somebody>');")
	serve := func(p *Pages, method string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		p.Scripted(w, httptest.NewRequest(method, "/a/page?request_id=request-of-a-program", nil), "Say yes & go", script)
		return w
	}

	t.Run("the shared script and then the one given, in the frame of the others", func(t *testing.T) {
		t.Parallel()
		p, _ := newPagesBench(pagesSettings{captcha: pagesCaptcha})
		w := serve(p, http.MethodGet)
		assert.Equal(t, http.StatusOK, w.Code)
		pagesHeaders(t, w, policyScript(pagesNonce(t, w), pagesCaptcha), noReferrer)
		body := w.Body.String()
		assert.Contains(t, body, "<title>Say yes &amp; go</title>")
		assert.Contains(t, body, "<h1>Sign in</h1>")
		assert.Contains(t, body, string(proveScript+script)+"</script>", "a script is written as it is")
		assert.Contains(t, body, `data-captcha-key="site-key"`)
		assert.NotContains(t, body, "request-of-a-program")
	})

	t.Run("it is only read", func(t *testing.T) {
		t.Parallel()
		p, _ := newPagesBench(pagesSettings{})
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodHead} {
			w := serve(p, method)
			assert.Equal(t, http.StatusMethodNotAllowed, w.Code, method)
			assert.Equal(t, http.MethodGet, w.Header().Get("Allow"), method)
			assert.NotContains(t, w.Body.String(), "<script", method)
		}
	})
}

func TestSignedOutPage(t *testing.T) {
	t.Parallel()
	p, _ := newPagesBench(pagesSettings{})
	w := pagesGet(t, p, apps.SignedOutPath)
	pagesHeaders(t, w, policyPlain, noReferrer)
	assert.NotContains(t, w.Body.String(), "<script")

	asked := pagesGet(t, p, apps.SignedOutPath+"?state=a-word&client_id=an-app")
	assert.Equal(t, w.Body.String(), asked.Body.String())
}

func TestDeclined(t *testing.T) {
	t.Parallel()
	p, _ := newPagesBench(pagesSettings{})
	w := httptest.NewRecorder()
	p.Declined(w, pagesAsk())
	assert.Equal(t, http.StatusOK, w.Code)
	pagesHeaders(t, w, policyPlain, noReferrer)
	assert.Contains(t, w.Body.String(), "<h1>You said no</h1>")
	assert.Contains(t, w.Body.String(), "Nothing was sent to the app.")
	assert.NotContains(t, w.Body.String(), "<script")
}

func TestAskSignOut(t *testing.T) {
	t.Parallel()
	ask := apps.SignOutAsk{
		Ticket: "ticket-1", Browser: "only-the-browser-has-this", ClientID: "client-1", ClientName: `<b>Wiki</b> & "more"`,
		ReturnTo: "https://wiki.example.com/bye?a=1&b=2", State: `"><script>alert(1)</script>`,
	}
	show := func(t *testing.T, ask apps.SignOutAsk) *httptest.ResponseRecorder {
		t.Helper()
		p, logs := newPagesBench(pagesSettings{})
		w := httptest.NewRecorder()
		p.AskSignOut(w, pagesAsk(), "https://id.example.com/oidc/logout/confirm", ask)
		require.Equal(t, http.StatusOK, w.Code)
		assert.Zero(t, logs.Len())
		return w
	}

	t.Run("its fields", func(t *testing.T) {
		t.Parallel()
		w := show(t, ask)
		pagesHeaders(t, w, policyForm("'self' https://wiki.example.com", ""), "strict-origin")
		action, fields := pagesForm(t, w.Body.String())
		assert.Equal(t, "https://id.example.com/oidc/logout/confirm", action)
		assert.Equal(t, map[string]string{
			"confirm_ticket": "ticket-1", "client_id": "client-1",
			"post_logout_redirect_uri": ask.ReturnTo, "state": ask.State,
		}, fields)
	})

	t.Run("a name with a tag in it is text", func(t *testing.T) {
		t.Parallel()
		body := show(t, ask).Body.String()
		assert.Contains(t, body, "<strong>&lt;b&gt;Wiki&lt;/b&gt; &amp; &#34;more&#34;</strong>")
		assert.NotContains(t, body, "<b>")
		assert.NotContains(t, body, "<script")
	})

	t.Run("the browser's secret is nowhere", func(t *testing.T) {
		t.Parallel()
		assert.NotContains(t, show(t, ask).Body.String(), ask.Browser)
	})

	t.Run("an app that is not named, and nowhere to go back to", func(t *testing.T) {
		t.Parallel()
		w := show(t, apps.SignOutAsk{Ticket: "ticket-1"})
		assert.Contains(t, w.Body.String(), "An app asked to end your sign-in.")
		assert.Contains(t, w.Header().Get("Content-Security-Policy"), "form-action 'self';")
	})
}

func TestPost(t *testing.T) {
	t.Parallel()
	send := func(post apps.Post) (*httptest.ResponseRecorder, *observer.ObservedLogs) {
		p, logs := newPagesBench(pagesSettings{})
		w := httptest.NewRecorder()
		p.Post(w, pagesAsk(), post)
		return w, logs
	}

	t.Run("the address, the field and the state are text", func(t *testing.T) {
		t.Parallel()
		post := apps.Post{
			Action: "https://wiki.example.com/acs?of=a&and=b", Field: "SAMLResponse", Value: "PGE+/w==",
			RelayState: `"><script>alert(1)</script>`,
		}
		w, _ := send(post)
		require.Equal(t, http.StatusOK, w.Code)
		pagesHeaders(t, w, policyForm("https://wiki.example.com", pagesNonce(t, w)), noReferrer)
		action, fields := pagesForm(t, w.Body.String())
		assert.Equal(t, post.Action, action)
		assert.Equal(t, map[string]string{"SAMLResponse": post.Value, "RelayState": post.RelayState}, fields)
		assert.Contains(t, w.Body.String(), `<button class="primary" type="submit">Continue</button>`)
	})

	t.Run("no state", func(t *testing.T) {
		t.Parallel()
		w, _ := send(apps.Post{Action: "https://wiki.example.com/acs", Field: "SAMLResponse", Value: "answer"})
		_, fields := pagesForm(t, w.Body.String())
		assert.Equal(t, map[string]string{"SAMLResponse": "answer"}, fields)
	})

	t.Run("an address with a script in it", func(t *testing.T) {
		t.Parallel()
		w, logs := send(apps.Post{Action: "javascript:alert(1)", Field: "SAMLResponse", Value: "the-answer"})
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.NotContains(t, w.Body.String(), "alert(1)")
		assert.NotContains(t, w.Body.String(), "the-answer")
		assert.NotContains(t, w.Body.String(), "<form")
		assert.Equal(t, 1, logs.FilterLevelExact(zapcore.ErrorLevel).Len())
	})
}

func TestProblem(t *testing.T) {
	t.Parallel()
	refused := identity.Refuse(connect.CodePermissionDenied, refusal.AppNotOpened, "this app is not open to you")
	tell := func(r *http.Request, err error) (*httptest.ResponseRecorder, *observer.ObservedLogs) {
		p, logs := newPagesBench(pagesSettings{})
		w := httptest.NewRecorder()
		p.Problem(w, r, err)
		return w, logs
	}
	looks := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, apps.AuthorizePath+"?client_id=an-app&state=a-word", nil)
		r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		return r
	}

	t.Run("a refusal in its own sentence", func(t *testing.T) {
		t.Parallel()
		w, logs := tell(looks(), refused)
		assert.Equal(t, http.StatusForbidden, w.Code)
		pagesHeaders(t, w, policyPlain, noReferrer)
		assert.Contains(t, w.Body.String(), `<p class="said">this app is not open to you</p>`)
		assert.NotContains(t, w.Body.String(), string(refusal.AppNotOpened))
		assert.Zero(t, logs.Len(), "a refusal is no fault of ours")
	})

	t.Run("a fault says only that there was one", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("the database at 192.0.2.9 is away")
		w, logs := tell(looks(), fault)
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.Contains(t, w.Body.String(), somethingWrong)
		assert.NotContains(t, w.Body.String(), "192.0.2.9")
		require.Equal(t, 1, logs.Len())
		assert.Equal(t, zapcore.ErrorLevel, logs.All()[0].Level)
		assert.Equal(t, fault.Error(), logs.All()[0].ContextMap()["error"])
	})

	t.Run("nothing of the request is on the page", func(t *testing.T) {
		t.Parallel()
		w, _ := tell(looks(), refused)
		assert.NotContains(t, w.Body.String(), "an-app")
		assert.NotContains(t, w.Body.String(), "a-word")
	})

	t.Run("a program gets the sentence alone", func(t *testing.T) {
		t.Parallel()
		asks := httptest.NewRequest(http.MethodGet, apps.AuthorizePath, nil)
		asks.Header.Set("Accept", "application/json")
		for _, r := range []*http.Request{
			asks, httptest.NewRequest(http.MethodPost, apps.TokenPath, nil), httptest.NewRequest(http.MethodPost, apps.UserInfoPath, nil),
		} {
			w, _ := tell(r, refused)
			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, "this app is not open to you\n", w.Body.String())
			assert.Equal(t, "text/plain; charset=utf-8", w.Header().Get("Content-Type"))
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		}
	})

	t.Run("a browser that names no kind of answer gets a page", func(t *testing.T) {
		t.Parallel()
		w, _ := tell(httptest.NewRequest(http.MethodGet, apps.AuthorizePath, nil), refused)
		assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	})
}

func TestStatusOf(t *testing.T) {
	t.Parallel()
	for code, status := range map[connect.Code]int{
		connect.CodeNotFound:           http.StatusNotFound,
		connect.CodePermissionDenied:   http.StatusForbidden,
		connect.CodeUnauthenticated:    http.StatusForbidden,
		connect.CodeAborted:            http.StatusConflict,
		connect.CodeAlreadyExists:      http.StatusConflict,
		connect.CodeResourceExhausted:  http.StatusTooManyRequests,
		connect.CodeUnavailable:        http.StatusServiceUnavailable,
		connect.CodeInvalidArgument:    http.StatusBadRequest,
		connect.CodeFailedPrecondition: http.StatusBadRequest,
	} {
		assert.Equal(t, status, statusOf(code), code.String())
	}
}
