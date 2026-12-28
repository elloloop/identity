package connection

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
)

// provingGet is the request of a browser that a provider's page sends back to a company's return page.
func provingGet(tenantID string, query url.Values) *http.Request {
	return httptest.NewRequest(http.MethodGet, returnAddress(provingOrigin, tenantID)+"?"+query.Encode(), nil)
}

// state begins a sign-in at a connection and returns the state its provider is given. change is made to the attempt
// before it is kept.
func (b *provingBench) state(
	ctx context.Context, t *testing.T, conn identity.SignInConnection, change ...func(*identity.ProofAttempt),
) string {
	t.Helper()
	asked, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart(conn.ID))
	require.NoError(t, err)
	for _, do := range change {
		do(&asked.Attempt)
	}
	b.attempts.keep(asked.Attempt)
	page, err := url.Parse(asked.RedirectURL)
	require.NoError(t, err)
	if conn.Protocol == ProtocolSAML {
		return page.Query().Get("RelayState")
	}
	return page.Query().Get("state")
}

// outcome is what the log says became of the one answer that came since it was asked last.
func (b *provingBench) outcome(t *testing.T) string {
	t.Helper()
	lines := b.logs.FilterMessage("connection_returned").All()
	b.logs.TakeAll()
	require.Len(t, lines, 1)
	outcome, _ := lines[0].ContextMap()["outcome"].(string)
	level := zapcore.InfoLevel
	if outcome == returnFault {
		level = zapcore.ErrorLevel
	}
	assert.Equal(t, level, lines[0].Level)
	return outcome
}

func TestServeReturnOIDC(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme, beta := b.company(ctx, t, "acme.example"), b.company(ctx, t, "beta.example")
	p := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, p.settings())
	over := func(a *identity.ProofAttempt) { a.ExpiresAtMs = b.clock.Load() }
	still := func(*identity.ProofAttempt) {}

	for _, tc := range []struct {
		name, tenantID string
		attempt        func(*identity.ProofAttempt)
		brings         func(state string) url.Values
		outcome        string
		app            url.Values // what the app reads beside its state. nil where nobody is sent on
	}{
		{
			"a code", acme.TenantID, still,
			func(state string) url.Values {
				return url.Values{"code": {"a+code/of=its"}, "state": {state}, "iss": {p.URL}}
			},
			returnHandedOn,
			url.Values{"code": {"a+code/of=its"}},
		},
		{
			"a code of a provider that does not name itself", acme.TenantID, still,
			func(state string) url.Values {
				return url.Values{"code": {"a-code"}, "state": {state}, "session_state": {"its own"}}
			},
			returnHandedOn,
			url.Values{"code": {"a-code"}},
		},
		{
			"the person said no", acme.TenantID, still,
			func(state string) url.Values {
				return url.Values{"error": {"access_denied"}, "error_description": {"Alice said no."}, "state": {state}, "iss": {p.URL}}
			},
			returnDeclined,
			url.Values{"error": {"access_denied"}},
		},
		{
			"the provider said no", acme.TenantID, still,
			func(state string) url.Values { return url.Values{"error": {"server_error"}, "state": {state}} },
			returnDeclined,
			url.Values{"error": {"access_denied"}},
		},
		{
			"an unknown state", acme.TenantID, still,
			func(string) url.Values { return url.Values{"code": {"a-code"}, "state": {"a-state-of-nobody"}} },
			returnUnasked, nil,
		},
		{
			"an attempt that is over", acme.TenantID, over,
			func(state string) url.Values { return url.Values{"code": {"a-code"}, "state": {state}} },
			returnUnasked, nil,
		},
		{
			"an attempt that was proved", acme.TenantID, func(a *identity.ProofAttempt) { a.ProvedAtMs = 1 },
			func(state string) url.Values { return url.Values{"code": {"a-code"}, "state": {state}} },
			returnUnasked, nil,
		},
		{
			"the path names another company", beta.TenantID, still,
			func(state string) url.Values { return url.Values{"code": {"a-code"}, "state": {state}} },
			returnOtherCompany, nil,
		},
		{
			"another issuer named", acme.TenantID, still,
			func(state string) url.Values {
				return url.Values{"code": {"a-code"}, "state": {state}, "iss": {"https://signin.beta.example"}}
			},
			returnOtherIssuer, nil,
		},
		{
			"no state", acme.TenantID, still,
			func(string) url.Values { return url.Values{"code": {"a-code"}} },
			returnUnreadable, nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := b.state(ctx, t, conn, tc.attempt)
			w := b.opens(ctx, provingGet(tc.tenantID, tc.brings(state)))
			assert.Equal(t, tc.outcome, b.outcome(t))
			if tc.app == nil {
				assert.Equal(t, http.StatusBadRequest, w.Code)
				assert.Empty(t, w.Header().Get("Location"))
				assert.Contains(t, w.Body.String(), "This sign-in is over.")
				return
			}
			assert.Equal(t, http.StatusSeeOther, w.Code)
			app, query, _ := strings.Cut(w.Header().Get("Location"), "?")
			assert.Equal(t, provingReturn, app)
			got, err := url.ParseQuery(query)
			require.NoError(t, err)
			tc.app.Set("state", state)
			assert.Equal(t, tc.app, got)
		})
	}

	t.Run("a page loaded twice does the same twice", func(t *testing.T) {
		query := url.Values{"code": {"a-code"}, "state": {b.state(ctx, t, conn)}}
		first, second := b.opens(ctx, provingGet(acme.TenantID, query)), b.opens(ctx, provingGet(acme.TenantID, query))
		assert.Equal(t, http.StatusSeeOther, first.Code)
		assert.Equal(t, first.Header().Get("Location"), second.Header().Get("Location"))
		b.logs.TakeAll()
	})

	t.Run("the connection was removed meanwhile", func(t *testing.T) {
		gone := b.connection(ctx, t, beta.TenantID, p.settings())
		state := b.state(ctx, t, gone)
		_, err := b.rows.Delete(ctx, gone.ID)
		require.NoError(t, err)
		w := b.opens(ctx, provingGet(beta.TenantID, url.Values{"code": {"a-code"}, "state": {state}}))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, returnOtherCompany, b.outcome(t))
	})

	t.Run("the attempts cannot be read", func(t *testing.T) {
		state := b.state(ctx, t, conn)
		b.attempts.err = errProving
		defer func() { b.attempts.err = nil }()
		w := b.opens(ctx, provingGet(acme.TenantID, url.Values{"code": {"a-code"}, "state": {state}}))
		assert.Equal(t, http.StatusInternalServerError, w.Code)
		assert.NotContains(t, w.Body.String(), errProving.Error())
		assert.Equal(t, returnFault, b.outcome(t))
	})
}

func TestServeReturnSAML(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	conn := b.connection(ctx, t, acme.TenantID, newProvingSAML(t, provingNow).settings())
	const answer = "PHNhbWxwOlJlc3BvbnNlPg+/w=="

	t.Run("the answer reaches the app after the #", func(t *testing.T) {
		state := b.state(ctx, t, conn)
		w := b.opens(ctx, provingPost(acme.TenantID, url.Values{"SAMLResponse": {answer}, "RelayState": {state}}))
		assert.Equal(t, returnHandedOn, b.outcome(t))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
		app, fragment, _ := strings.Cut(provingLink(t, w), "#")
		assert.Equal(t, provingReturn, app)
		got, err := url.ParseQuery(fragment)
		require.NoError(t, err)
		assert.Equal(t, url.Values{"saml_response": {answer}, "state": {state}}, got)
	})

	// long posts an answer with which the whole form has so many bytes.
	long := func(t *testing.T, bytes int) *httptest.ResponseRecorder {
		t.Helper()
		form := "RelayState=" + url.QueryEscape(b.state(ctx, t, conn)) + "&SAMLResponse="
		form += strings.Repeat("A", bytes-len(form))
		r := httptest.NewRequest(http.MethodPost, returnAddress(provingOrigin, acme.TenantID), strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return b.opens(ctx, r)
	}
	t.Run("the longest there may be", func(t *testing.T) {
		assert.Equal(t, http.StatusOK, long(t, maxReturnBytes).Code)
		assert.Equal(t, returnHandedOn, b.outcome(t))
	})
	t.Run("one byte too long", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, long(t, maxReturnBytes+1).Code)
		assert.Equal(t, returnUnreadable, b.outcome(t))
	})

	t.Run("a GET with an answer", func(t *testing.T) {
		w := b.opens(ctx, provingGet(acme.TenantID, url.Values{"SAMLResponse": {answer}, "RelayState": {b.state(ctx, t, conn)}}))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Equal(t, returnUnreadable, b.outcome(t))
	})

	t.Run("a content type that is no form", func(t *testing.T) {
		r := provingPost(acme.TenantID, url.Values{"SAMLResponse": {answer}, "RelayState": {b.state(ctx, t, conn)}})
		r.Header.Set("Content-Type", "text/plain")
		assert.Equal(t, http.StatusBadRequest, b.opens(ctx, r).Code)
		assert.Equal(t, returnUnreadable, b.outcome(t))
	})

	t.Run("an answer nobody asked for", func(t *testing.T) {
		w := b.opens(ctx, provingPost(acme.TenantID, url.Values{"SAMLResponse": {answer}, "RelayState": {"where-the-company-likes"}}))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Open the app and sign in again.")
		assert.Equal(t, returnUnasked, b.outcome(t))
	})
}

func TestServeReturnHeaders(t *testing.T) {
	t.Parallel()
	b, ctx := newProvingBench(t)
	acme := b.company(ctx, t, "acme.example")
	p := newProvingProvider(t, b.clock)
	conn := b.connection(ctx, t, acme.TenantID, p.settings())
	bySAML := b.connection(ctx, t, b.company(ctx, t, "beta.example").TenantID, newProvingSAML(t, provingNow).settings())
	state, posted := b.state(ctx, t, conn), b.state(ctx, t, bySAML)
	const code, answer, unknown = "the-code-that-came", "dGhlLWFuc3dlci10aGF0LWNhbWU", "the-state-of-nobody"

	broken := provingGet(acme.TenantID, nil)
	broken.URL.RawQuery = "code=" + code + "&state=" + state + "%zz"
	twice := provingGet(acme.TenantID, url.Values{"code": {code}, "state": {state, state}})
	sorry := map[string]bool{}
	for _, tc := range []struct {
		name    string
		request *http.Request
		status  int
	}{
		{"handed on", provingGet(acme.TenantID, url.Values{"code": {code}, "state": {state}}), http.StatusSeeOther},
		{"declined", provingGet(acme.TenantID, url.Values{"error": {"access_denied"}, "state": {state}}), http.StatusSeeOther},
		{"posted", provingPost(bySAML.TenantID, url.Values{"SAMLResponse": {answer}, "RelayState": {posted}}), http.StatusOK},
		{"unasked", provingGet(acme.TenantID, url.Values{"code": {code}, "state": {unknown}}), http.StatusBadRequest},
		{"for another company", provingGet(bySAML.TenantID, url.Values{"code": {code}, "state": {state}}), http.StatusBadRequest},
		{"of another issuer", provingGet(acme.TenantID, url.Values{"code": {code}, "state": {state}, "iss": {"https://signin.beta.example"}}), http.StatusBadRequest},
		{"unreadable", broken, http.StatusBadRequest},
		{"twice", twice, http.StatusBadRequest},
		{"empty", provingGet(acme.TenantID, nil), http.StatusBadRequest},
	} {
		w := b.opens(ctx, tc.request)
		assert.Equal(t, tc.status, w.Code, tc.name)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"), tc.name)
		assert.Equal(t, "no-referrer", w.Header().Get("Referrer-Policy"), tc.name)
		assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"), tc.name)
		if tc.status == http.StatusSeeOther {
			continue
		}
		policy := w.Header().Get("Content-Security-Policy")
		assert.Contains(t, policy, "default-src 'none'", tc.name)
		assert.Contains(t, policy, "frame-ancestors 'none'", tc.name)
		if tc.status == http.StatusBadRequest {
			sorry[w.Body.String()] = true
		}
	}
	assert.Len(t, sorry, 1, "the page is the same whatever went wrong")

	assert.Equal(t, 9, b.logs.FilterMessage("connection_returned").Len(), "one line for each answer")
	for _, line := range b.logs.All() {
		text := fmt.Sprint(line.Message, line.ContextMap())
		for _, secret := range []string{state, posted, unknown, code, answer} {
			assert.NotContains(t, text, secret)
		}
	}
}

func TestReadReturn(t *testing.T) {
	t.Parallel()
	const form = "application/x-www-form-urlencoded"
	longest := strings.Repeat("s", maxStateBytes)
	for _, tc := range []struct {
		name, method, query, kind, body string
		want                            returned // the zero one where it cannot be read
	}{
		{
			"a code", http.MethodGet, "code=the-code&state=the-state&iss=https%3A%2F%2Fsignin.acme.example", "", "",
			returned{TenantID: "acme", State: "the-state", Code: "the-code", Issuer: "https://signin.acme.example"},
		},
		{
			"an answer", http.MethodPost, "", form, "SAMLResponse=a%2Bb%3D&RelayState=the-state",
			returned{TenantID: "acme", State: "the-state", SAMLResponse: "a+b="},
		},
		{
			"a form that names its characters", http.MethodPost, "", form + "; charset=UTF-8", "SAMLResponse=the-answer&RelayState=the-state",
			returned{TenantID: "acme", State: "the-state", SAMLResponse: "the-answer"},
		},
		{"an error", http.MethodGet, "error=access_denied&state=the-state", "", "", returned{TenantID: "acme", State: "the-state", Declined: true}},
		{"the longest state", http.MethodGet, "code=the-code&state=" + longest, "", "", returned{TenantID: "acme", State: longest, Code: "the-code"}},
		{
			"the query beside a form", http.MethodPost, "code=the-code&state=another", form, "SAMLResponse=the-answer&RelayState=the-state",
			returned{TenantID: "acme", State: "the-state", SAMLResponse: "the-answer"},
		},
		{"a code and an error", http.MethodGet, "code=the-code&error=access_denied&state=the-state", "", "", returned{}},
		{"neither", http.MethodGet, "state=the-state", "", "", returned{}},
		{"an empty code", http.MethodGet, "code=&state=the-state", "", "", returned{}},
		{"no state", http.MethodGet, "code=the-code", "", "", returned{}},
		{"nothing", http.MethodGet, "", "", "", returned{}},
		{"the state twice", http.MethodGet, "code=the-code&state=the-state&state=the-state", "", "", returned{}},
		{"the code twice", http.MethodGet, "code=the-code&code=another&state=the-state", "", "", returned{}},
		{"the answer twice", http.MethodPost, "", form, "SAMLResponse=the-answer&SAMLResponse=another&RelayState=the-state", returned{}},
		{"a state too long", http.MethodGet, "code=the-code&state=" + longest + "s", "", "", returned{}},
		{"an answer in the query of a GET", http.MethodGet, "SAMLResponse=the-answer&RelayState=the-state", "", "", returned{}},
		{"an answer in the query of a POST", http.MethodPost, "SAMLResponse=the-answer&RelayState=the-state", form, "", returned{}},
		{"a code that is posted", http.MethodPost, "", form, "code=the-code&state=the-state", returned{}},
		{"a body too long", http.MethodPost, "", form, "RelayState=the-state&SAMLResponse=" + strings.Repeat("A", maxReturnBytes), returned{}},
		{"another content type", http.MethodPost, "", "application/json", "SAMLResponse=the-answer&RelayState=the-state", returned{}},
		{"no content type", http.MethodPost, "", "", "SAMLResponse=the-answer&RelayState=the-state", returned{}},
		{"a query that cannot be read", http.MethodGet, "code=the-code&state=the-state%zz", "", "", returned{}},
		{"a form that cannot be read", http.MethodPost, "", form, "SAMLResponse=the-answer%&RelayState=the-state", returned{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(tc.method, "/company/acme/return", strings.NewReader(tc.body))
			r.URL.RawQuery = tc.query
			r.SetPathValue("tenant_id", "acme")
			if tc.kind != "" {
				r.Header.Set("Content-Type", tc.kind)
			}
			got, err := readReturn(httptest.NewRecorder(), r)
			assert.Equal(t, tc.want, got)
			if tc.want != (returned{}) {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, secret := range []string{"the-state", "the-code", "the-answer"} {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestAppAddress(t *testing.T) {
	t.Parallel()
	const app = "com.example.app:/signed-in"
	code := returned{State: "a&state", Code: "a+code"}
	answer := returned{State: "a&state", SAMLResponse: "ab+/w=="}
	for _, tc := range []struct {
		name, returnTo string
		back           returned
		want           string // empty where that is a fault
	}{
		{"a web address", provingReturn, code, provingReturn + "?code=a%2Bcode&state=a%26state"},
		{"one with a query", provingReturn + "?lang=de&team=a%26b", code, provingReturn + "?code=a%2Bcode&lang=de&state=a%26state&team=a%26b"},
		{"one with an empty query", provingReturn + "?", code, provingReturn + "?code=a%2Bcode&state=a%26state"},
		{"one that names a state itself", provingReturn + "?state=its-own", code, provingReturn + "?code=a%2Bcode&state=a%26state"},
		{"an app's own scheme", app, code, app + "?code=a%2Bcode&state=a%26state"},
		{"an answer goes after the #", provingReturn, answer, provingReturn + "#saml_response=ab%2B%2Fw%3D%3D&state=a%26state"},
		{"an answer beside a query", provingReturn + "?lang=de", answer, provingReturn + "?lang=de#saml_response=ab%2B%2Fw%3D%3D&state=a%26state"},
		{"an answer for an app's own scheme", app, answer, app + "#saml_response=ab%2B%2Fw%3D%3D&state=a%26state"},
		{"said no", provingReturn, returned{State: "a&state", Declined: true}, provingReturn + "?error=access_denied&state=a%26state"},
		{"one with a # and a code", provingReturn + "#top", code, ""},
		{"one with a # and an answer", provingReturn + "#top", answer, ""},
		{"a query that cannot be read", provingReturn + "?lang=%zz", code, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := appAddress(tc.returnTo, tc.back)
			assert.Equal(t, tc.want, got)
			if tc.want != "" {
				assert.NoError(t, err)
				return
			}
			provingFault(t, err)
			assert.NotContains(t, err.Error(), "a+code")
		})
	}
}

// provingHungUp is a browser that is gone before its page is written.
type provingHungUp struct{ http.ResponseWriter }

func (provingHungUp) Write([]byte) (int, error) { return 0, errProving }

func TestHandOverPage(t *testing.T) {
	t.Parallel()
	page := func(t *testing.T, address string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		w := httptest.NewRecorder()
		require.NoError(t, handOverPage(w, address))
		return w, w.Body.String()
	}

	t.Run("the address is escaped in the link", func(t *testing.T) {
		t.Parallel()
		const address = provingReturn + "?lang=de&team=design#saml_response=ab%2B%2Fw%3D%3D&state=a%26state"
		w, body := page(t, address)
		assert.Contains(t, body, "?lang=de&amp;team=design#")
		assert.Equal(t, address, provingLink(t, w))
	})

	t.Run("the script's hash is in the policy", func(t *testing.T) {
		t.Parallel()
		w, body := page(t, provingReturn+"#state=a-state")
		scripts := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(body, -1)
		require.Len(t, scripts, 1)
		digest := sha256.Sum256([]byte(scripts[0][1]))
		policy := w.Header().Get("Content-Security-Policy")
		assert.Contains(t, policy, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"';")
		assert.NotContains(t, policy, "unsafe")
	})

	t.Run("a quote does not end the attribute", func(t *testing.T) {
		t.Parallel()
		_, body := page(t, provingReturn+`#state="><script>alert(1)</script>`)
		assert.Equal(t, 1, strings.Count(body, "<script>"))
		assert.NotContains(t, body, `state=">`)
	})

	t.Run("an app's own scheme stays as it is", func(t *testing.T) {
		t.Parallel()
		const address = "com.example.app:/signed-in#saml_response=ab%2B&state=a-state"
		w, _ := page(t, address)
		assert.Equal(t, address, provingLink(t, w))
	})

	t.Run("the browser hung up", func(t *testing.T) {
		t.Parallel()
		err := handOverPage(provingHungUp{httptest.NewRecorder()}, provingReturn+"#state=a-state")
		require.ErrorIs(t, err, errProving)
		assert.NotContains(t, err.Error(), "a-state")
	})
}

func TestSorryPage(t *testing.T) {
	t.Parallel()
	page := func(name, color string, status int) *httptest.ResponseRecorder {
		p := identity.Project{}
		p.Look.Name, p.Look.Color = name, color
		w := httptest.NewRecorder()
		sorryPage(w, p, status)
		return w
	}

	t.Run("the project's name is escaped", func(t *testing.T) {
		t.Parallel()
		body := page(`<b>Acme</b> & "Co"`, "#1a73e8", http.StatusBadRequest).Body.String()
		assert.NotContains(t, body, "<b>")
		assert.Contains(t, body, "<h1>&lt;b&gt;Acme&lt;/b&gt; &amp; &#34;Co&#34;</h1>")
		assert.Contains(t, body, "#1a73e8")
	})

	t.Run("a color cannot leave its place", func(t *testing.T) {
		t.Parallel()
		body := page("Acme", "red } body { display: none", http.StatusBadRequest).Body.String()
		assert.NotContains(t, body, "display: none")
	})

	t.Run("a project with no name", func(t *testing.T) {
		t.Parallel()
		body := page("", "", http.StatusBadRequest).Body.String()
		assert.Contains(t, body, "<title>Sign in again</title>")
		assert.NotContains(t, body, "<h1>")
		assert.Contains(t, body, "This sign-in is over. Open the app and sign in again.")
	})

	t.Run("the same body for each cause", func(t *testing.T) {
		t.Parallel()
		refused, fault := page("Acme", "#1a73e8", http.StatusBadRequest), page("Acme", "#1a73e8", http.StatusInternalServerError)
		assert.Equal(t, http.StatusBadRequest, refused.Code)
		assert.Equal(t, http.StatusInternalServerError, fault.Code)
		assert.Equal(t, refused.Body.String(), fault.Body.String())
		assert.Equal(t, sorryPolicy, refused.Header().Get("Content-Security-Policy"))
	})
}
