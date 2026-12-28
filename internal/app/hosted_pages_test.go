package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/oauth"
)

const (
	pagesOrigin = "https://sign-in.example.com"
	pagesStart  = pagesOrigin + "/oauth/start/google"
	pagesCookie = hostedOAuthCSRFCookiePrefix + "google"
)

// pagesLost is a table of projects that cannot be read.
type pagesLost struct{}

func (pagesLost) ActiveProjectByID(context.Context, string) (*service.AdminProject, error) {
	return nil, errors.New("the table is locked")
}

// pagesBrowser is a person's browser at the pages of a server, with the cookies it was given.
type pagesBrowser struct {
	pages   http.Handler
	flow    hosted
	cookies map[string]string
	// headers go with every request.
	headers map[string]string
}

// newPagesBrowser is a browser at a new server of w. projects is where the server reads whether a project is there; nil
// asks nobody.
func newPagesBrowser(ctx context.Context, t *testing.T, w *hostedWorld, projects service.ActiveProjectStore) *pagesBrowser {
	t.Helper()
	cfg := newTestConfig()
	cfg.DefaultProjectID = identity.ProjectOf(ctx).ID // So the list of the host is the one of this project.
	returns, err := service.ParseReturnAllowlist(hostedAppsPage + "," + pagesOrigin + "/auth/code")
	require.NoError(t, err)
	flow := w.server()
	flow.h.cfg = cfg
	flow.h.kept.auth = service.NewAuthServiceWithOAuth(nil, cfg, jwttest.NewSigner(t, "pages"), nil, nil, zap.NewNop(), oauth.NewRegistry()).
		WithActiveProjects(projects).
		WithHostReturnAllowlist(returns)
	mux := http.NewServeMux()
	newHostedPages(flow.h, flow.a).mount(mux)
	return &pagesBrowser{pages: mux, flow: flow, cookies: map[string]string{}}
}

// pagesAnswer is what a page answered.
type pagesAnswer struct {
	StatusCode int
	Header     http.Header
	Cookies    []*http.Cookie
	Says       string
}

// open asks for an address, with a form where there is one, and keeps the cookies of the answer.
func (b *pagesBrowser) open(ctx context.Context, t *testing.T, method, address string, form url.Values) pagesAnswer {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, address, body).WithContext(ctx)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range b.headers {
		r.Header.Set(name, value)
	}
	for name, value := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value}) //nolint:gosec // G124: what a test's own browser brings, which no page sets.
	}
	recorded := httptest.NewRecorder()
	b.pages.ServeHTTP(recorded, r)
	came := recorded.Result()
	require.NoError(t, came.Body.Close())
	answer := pagesAnswer{
		StatusCode: came.StatusCode, Header: came.Header, Cookies: came.Cookies(), Says: strings.TrimSpace(recorded.Body.String()),
	}
	assert.Equal(t, "no-store", answer.Header.Get("Cache-Control"), "%s %s is kept nowhere, however it is answered", method, address)
	for _, cookie := range answer.Cookies {
		if cookie.MaxAge < 0 {
			delete(b.cookies, cookie.Name)
		} else {
			b.cookies[cookie.Name] = cookie.Value
		}
	}
	return answer
}

// begin begins a sign-in and returns the state that the provider gets.
func (b *pagesBrowser) begin(ctx context.Context, t *testing.T, more string) string {
	t.Helper()
	answer := b.open(ctx, t, http.MethodGet, pagesStart+"?return_to="+url.QueryEscape(hostedAppsPage)+more, nil)
	require.Equal(t, http.StatusFound, answer.StatusCode)
	page := answer.Header.Get("Location")
	require.True(t, strings.HasPrefix(page, hostedProvidersPage+"?"), page)
	query := hostedQuery(t, page)
	assert.Equal(t, hostedOwnPage, query.Get("redirect_uri"), "the one address the provider knows")
	return query.Get("state")
}

func TestHostedPages(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)

	t.Run("there and back", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		state := b.begin(ctx, t, "")
		require.NotEmpty(t, b.cookies[pagesCookie])

		answer := b.open(ctx, t, http.MethodGet, hostedOwnPage+"?"+url.Values{"state": {state}, "code": {"code-1"}}.Encode(), nil)
		require.Equal(t, http.StatusFound, answer.StatusCode)
		target := answer.Header.Get("Location")
		assert.True(t, strings.HasPrefix(target, hostedAppsPage+"?"), target)
		assert.NotContains(t, target, "code-1", "the provider's own code stays here")
		assert.Empty(t, b.cookies, "nothing is left to come back for")

		_, back, err := b.flow.Redeem(ctx, hostedQuery(t, target).Get("code"), "")
		require.NoError(t, err)
		assert.Equal(t, "code-1", back.Code)
	})

	t.Run("the cookie", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		answer := b.open(ctx, t, http.MethodGet, pagesStart+"?return_to="+url.QueryEscape(hostedAppsPage), nil)
		cookies := answer.Cookies
		require.Len(t, cookies, 1)
		assert.Equal(t, pagesCookie, cookies[0].Name)
		assert.True(t, cookies[0].Secure)
		assert.True(t, cookies[0].HttpOnly, "no script reads it")
		assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
		assert.Equal(t, hostedCookieSeconds, cookies[0].MaxAge)
	})

	t.Run("a provider that posts its answer", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		state := b.begin(ctx, t, "")
		answer := b.open(ctx, t, http.MethodPost, hostedOwnPage,
			url.Values{"state": {state}, "code": {"code-1"}, "user": {`{"name":"Alice"}`}})
		require.Equal(t, http.StatusFound, answer.StatusCode)
		_, back, err := b.flow.Redeem(ctx, hostedQuery(t, answer.Header.Get("Location")).Get("code"), "")
		require.NoError(t, err)
		assert.JSONEq(t, `{"name":"Alice"}`, back.AppleUserJSON, "it is said once, at the first sign-in")
	})

	t.Run("the person said no", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		state := b.begin(ctx, t, "")
		answer := b.open(ctx, t, http.MethodGet,
			hostedOwnPage+"?"+url.Values{"state": {state}, "error": {"user_cancelled"}}.Encode(), nil)
		assert.Equal(t, http.StatusFound, answer.StatusCode)
		assert.Equal(t, hostedAppsPage+"?error=access_denied", answer.Header.Get("Location"))
	})

	t.Run("two sign-ins in one browser", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		states := []string{b.begin(ctx, t, ""), b.begin(ctx, t, "")}
		assert.Len(t, strings.Split(b.cookies[pagesCookie], "."), 2)
		for left, state := range states {
			answer := b.open(ctx, t, http.MethodGet,
				hostedOwnPage+"?"+url.Values{"state": {state}, "code": {"code-1"}}.Encode(), nil)
			assert.Equal(t, http.StatusFound, answer.StatusCode, "sign-in %d", left+1)
		}
		assert.Empty(t, b.cookies)
	})

	t.Run("a cookie nobody can read begins anew", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		b.cookies[pagesCookie] = "one..two"
		b.begin(ctx, t, "")
		assert.NotContains(t, b.cookies[pagesCookie], ".")
	})

	t.Run("the project's key goes along", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		for name, tc := range map[string]struct{ header, query, want string }{
			"none":          {},
			"in the query":  {query: "key-2", want: "key-2"},
			"in the header": {header: "key-1", query: "key-2", want: "key-1"},
		} {
			b.headers = map[string]string{middleware.ProjectKeyHeader: tc.header}
			key, _ := oauth.SplitProjectKeyState(b.begin(ctx, t, "&"+middleware.ProjectKeyParam+"="+tc.query))
			assert.Equal(t, tc.want, key, name)
		}
	})

	t.Run("the page that shows a code", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, nil)
		answer := b.open(ctx, t, http.MethodGet, pagesOrigin+"/auth/code", nil)
		assert.NotEqual(t, http.StatusNotFound, answer.StatusCode, "it is on, as the list names it")
		assert.Contains(t, answer.Header.Get("Content-Type"), "text/html")
	})
}

func TestHostedPagesRefuseAStart(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	ours := "?return_to=" + url.QueryEscape(hostedAppsPage)
	codePage := "?return_to=" + url.QueryEscape(pagesOrigin+"/auth/code")
	for name, tc := range map[string]struct {
		method, address string
		status          int
		says            string
	}{
		"another method": {http.MethodPost, pagesStart + ours, http.StatusMethodNotAllowed, "method not allowed"},
		"only a look":    {http.MethodHead, pagesStart + ours, http.StatusMethodNotAllowed, "method not allowed"},
		"no provider":    {http.MethodGet, pagesOrigin + "/oauth/start/" + ours, http.StatusBadRequest, "provider is required"},
		"more after the provider": {
			http.MethodGet, pagesStart + "/more" + ours, http.StatusBadRequest, "provider is required",
		},
		"a provider the project does not have": {
			http.MethodGet, pagesOrigin + "/oauth/start/other" + ours, http.StatusBadRequest, "could not start oauth",
		},
		"no address of an app": {http.MethodGet, pagesStart, http.StatusBadRequest, "return_to is not allowed"},
		"an address on no list": {
			http.MethodGet, pagesStart + "?return_to=https://mallory.example/", http.StatusBadRequest, "return_to is not allowed",
		},
		"a challenge in clear": {
			http.MethodGet, pagesStart + ours + "&code_challenge=abc&code_challenge_method=plain", http.StatusBadRequest,
			"code_challenge must be an S256 challenge sent with code_challenge_method=S256",
		},
		"a code to copy that anybody could use": {
			http.MethodGet, pagesStart + codePage, http.StatusBadRequest,
			"a sign-in that returns to the code page needs code_challenge with code_challenge_method=S256",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPagesBrowser(ctx, t, w, nil)
			answer := b.open(ctx, t, tc.method, tc.address, nil)
			assert.Equal(t, tc.status, answer.StatusCode)
			assert.Equal(t, tc.says, answer.Says)
			assert.Empty(t, b.cookies)
			assert.Empty(t, answer.Header.Get("Location"), "nobody goes to a provider for it")
		})
	}

	t.Run("while the project's list cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newPagesBrowser(ctx, t, w, pagesLost{})
		answer := b.open(ctx, t, http.MethodGet, pagesStart+ours, nil)
		assert.Equal(t, http.StatusServiceUnavailable, answer.StatusCode)
		assert.Equal(t, "the project's return URLs are unavailable", answer.Says)
	})
}

func TestHostedPagesSayWhatFailed(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	ours := "?return_to=" + url.QueryEscape(hostedAppsPage)
	b := newPagesBrowser(ctx, t, w, nil)

	b.open(ctx, t, http.MethodGet, pagesOrigin+"/oauth/start/other"+ours, nil)
	lines := w.lines.FilterMessage(refusal.MsgRPC).All()
	require.Len(t, lines, 1, "a refusal is one line")
	said := lines[0].ContextMap()
	assert.Equal(t, string(refusal.ProviderNotOffered), said["reason"])
	assert.Equal(t, "other", said["provider"])
	assert.Equal(t, identity.ProjectOf(ctx).ID, said["project_id"])

	over, cancel := context.WithCancel(ctx)
	cancel()
	answer := b.open(over, t, http.MethodGet, pagesStart+ours, nil)
	assert.Equal(t, http.StatusServiceUnavailable, answer.StatusCode, "a fault of the server is not the caller's")
	assert.Equal(t, "could not start oauth", answer.Says)
	assert.Equal(t, 1, w.lines.FilterMessage("hosted_oauth_start_failed").Len())
	assert.Empty(t, b.cookies)
}

func TestHostedPagesRefuseACallback(t *testing.T) {
	t.Parallel()
	w, ctx := newHostedWorld(t)
	for name, tc := range map[string]struct {
		method, address string
		form            url.Values
		cookie          string // in place of the browser's own
		status          int
		says            string
	}{
		"another method": {method: http.MethodPut, address: hostedOwnPage, status: http.StatusMethodNotAllowed, says: "method not allowed"},
		"no provider": {
			method: http.MethodGet, address: pagesOrigin + "/oauth/callback/", status: http.StatusBadRequest, says: "provider is required",
		},
		"a form without an end": {
			method: http.MethodPost, address: hostedOwnPage, form: url.Values{"user": {strings.Repeat("a", middleware.OAuthFormMaxBytes)}},
			status: http.StatusBadRequest, says: "bad request",
		},
		"another browser":               {method: http.MethodGet, address: hostedOwnPage, cookie: "-", status: http.StatusBadRequest, says: "oauth failed"},
		"a token of another sign-in":    {method: http.MethodGet, address: hostedOwnPage, cookie: "other", status: http.StatusBadRequest, says: "oauth failed"},
		"a provider nobody was sent to": {method: http.MethodGet, address: pagesOrigin + "/oauth/callback/other", status: http.StatusBadRequest, says: "oauth failed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newPagesBrowser(ctx, t, w, nil)
			state := b.begin(ctx, t, "")
			switch tc.cookie {
			case "":
			case "-":
				b.cookies = map[string]string{}
			default:
				b.cookies[pagesCookie] = tc.cookie
			}
			address := tc.address
			if tc.form == nil {
				address += "?" + url.Values{"state": {state}, "code": {"code-1"}}.Encode()
			}
			answer := b.open(ctx, t, tc.method, address, tc.form)
			assert.Equal(t, tc.status, answer.StatusCode)
			assert.Equal(t, tc.says, answer.Says)
			assert.Empty(t, answer.Header.Get("Location"), "no address can be trusted, so the browser goes nowhere")
		})
	}
}
