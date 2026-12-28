package appweb

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/apppages"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

const webBye = "https://reader.example.com/bye"

// webSignOut is the address an app sends a browser to when somebody signs out in it.
func webSignOut(app webApp, hint string, change ...func(url.Values)) string {
	query := url.Values{
		"id_token_hint": {hint}, "client_id": {app.id}, "post_logout_redirect_uri": {webBye}, "state": {webState},
	}
	for _, c := range change {
		c(query)
	}
	return apps.EndSessionPath + "?" + query.Encode()
}

// old returns an id token as it would be had it been signed ten minutes earlier.
func (b *webBench) old(t *testing.T, idToken string) string {
	t.Helper()
	parts := strings.Split(idToken, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	issued, ok := claims["iat"].(float64)
	require.True(t, ok)
	claims["iat"] = int64(issued) - 600
	signed, err := b.signer.SignClaims(b.ctx, claims)
	require.NoError(t, err)
	return signed
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	app := b.app(t, store.ClientConfidential)

	t.Run("a new hint goes straight back", func(t *testing.T) {
		t.Parallel()
		tokens := b.tokens(b.person(t, webAccount), t, app)
		answer := b.get(t, webSignOut(app, tokens.ID))
		assert.Equal(t, http.StatusFound, answer.status)
		to := answer.to(t)
		assert.Equal(t, webState, to.Query().Get("state"))
		assert.True(t, strings.HasPrefix(to.String(), webBye+"?"))
		assert.Equal(t, http.StatusUnauthorized, b.profile(t, tokens.Access).status)
	})
	t.Run("an old hint is asked about first", func(t *testing.T) {
		t.Parallel()
		tokens := b.tokens(b.person(t, webAccount), t, app)
		answer := b.get(t, webSignOut(app, b.old(t, tokens.ID)))
		answer.told(t, http.StatusOK, "Reader")
		action, fields := answer.form(t)
		assert.Equal(t, apps.EndSessionPath, action)
		assert.NotEmpty(t, fields.Get("confirm_ticket"))
		assert.Equal(t, []string{app.id, webBye, webState},
			[]string{fields.Get("client_id"), fields.Get("post_logout_redirect_uri"), fields.Get("state")})

		cookie := answer.cookie(t, signOutCookie)
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteStrictMode, cookie.SameSite)
		assert.Equal(t, int(signOutCookieLasts.Seconds()), cookie.MaxAge)
		assert.NotContains(t, answer.body, cookie.Value)
		assert.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status, "nothing ended yet")
	})
	t.Run("an address that is not the app's leads to our own page", func(t *testing.T) {
		t.Parallel()
		tokens := b.tokens(b.person(t, webAccount), t, app)
		to := b.get(t, webSignOut(app, tokens.ID, webWith("post_logout_redirect_uri", webBye+"2"))).to(t)
		assert.Equal(t, b.server.URL+apps.SignedOutPath, to.String())
	})
	for name, change := range map[string]func(url.Values){
		"an address over the bound":  webWith("post_logout_redirect_uri", webBye+"?"+strings.Repeat("x", 4096)),
		"a state over the bound":     webWith("state", strings.Repeat("x", 4096)),
		"a hint that is not of ours": webWith("id_token_hint", "eyJhbGciOiJub25lIn0.e30."),
		"a hint of another app":      webWith("client_id", "somebody-else"),
	} {
		t.Run(name+" is told in our words", func(t *testing.T) {
			t.Parallel()
			tokens := b.tokens(b.person(t, webAccount), t, app)
			answer := b.get(t, webSignOut(app, tokens.ID, change))
			answer.told(t, http.StatusBadRequest, "")
			assert.NotContains(t, answer.body, "xxxx")
			assert.NotContains(t, answer.body, "reader.example.com")
			assert.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status)
		})
	}
}

func TestConfirmSignOut(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	app := b.app(t, store.ClientConfidential)

	// asked shows somebody the page, and returns its form.
	asked := func(t *testing.T, browser *http.Client) (webTokens, url.Values) {
		t.Helper()
		tokens := b.tokens(b.person(t, webAccount), t, app)
		_, fields := webSend(t, browser, b.request(t, webSignOut(app, b.old(t, tokens.ID)), nil)).form(t)
		return tokens, fields
	}
	confirm := func(t *testing.T, browser *http.Client, fields url.Values, origin string) webAnswer {
		t.Helper()
		r := b.request(t, apps.EndSessionPath, fields)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return webSend(t, browser, r)
	}

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		browser := b.browser(t)
		tokens, fields := asked(t, browser)
		answer := confirm(t, browser, fields, b.server.URL)
		assert.Equal(t, http.StatusSeeOther, answer.status)
		assert.Equal(t, webState, answer.to(t).Query().Get("state"))
		assert.True(t, strings.HasPrefix(answer.to(t).String(), webBye+"?"))
		assert.Negative(t, answer.cookie(t, signOutCookie).MaxAge)
		assert.Equal(t, http.StatusUnauthorized, b.profile(t, tokens.Access).status)
	})
	t.Run("from another site", func(t *testing.T) {
		t.Parallel()
		browser := b.browser(t)
		tokens, fields := asked(t, browser)
		for _, origin := range []string{"https://elsewhere.example.com", "null", ""} {
			confirm(t, browser, fields, origin).told(t, http.StatusForbidden, "this came from another site")
		}
		assert.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status)
	})
	t.Run("without the cookie, or with another's", func(t *testing.T) {
		t.Parallel()
		tokens, fields := asked(t, b.browser(t))
		confirm(t, b.browser(t), fields, b.server.URL).told(t, http.StatusBadRequest, "")
		another := b.browser(t)
		_, _ = asked(t, another)
		confirm(t, another, fields, b.server.URL).told(t, http.StatusBadRequest, "")
		assert.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status)
	})
}

func TestFromHere(t *testing.T) {
	t.Parallel()
	const issuer = "https://auth.example.com/oidc"
	for name, tt := range map[string]struct {
		origin, referer string
		want            bool
	}{
		"this origin":                    {origin: "https://auth.example.com", want: true},
		"this origin in capitals":        {origin: "https://AUTH.example.com", want: true},
		"a page of this origin":          {referer: "https://auth.example.com/oidc/end-session?state=1", want: true},
		"the origin goes before a page":  {origin: "https://elsewhere.example.com", referer: "https://auth.example.com/"},
		"a neighbour's host":             {origin: "https://app.example.com"},
		"a host that begins as this one": {origin: "https://auth.example.com.elsewhere.example"},
		"another port":                   {origin: "https://auth.example.com:8443"},
		"another scheme":                 {origin: "http://auth.example.com"},
		"an origin that is hidden":       {origin: "null", referer: "https://auth.example.com/"},
		"neither":                        {},
		"no address at all":              {origin: "https://%zz"},
	} {
		r := webAsk(http.MethodPost, apps.EndSessionPath, "confirm_ticket=1")
		if tt.origin != "" {
			r.Header.Set("Origin", tt.origin)
		}
		if tt.referer != "" {
			r.Header.Set("Referer", tt.referer)
		}
		assert.Equal(t, tt.want, fromHere(r, issuer), name)
	}
	r := webAsk(http.MethodPost, apps.EndSessionPath, "")
	r.Header.Set("Origin", "https://auth.example.com")
	assert.False(t, fromHere(r, "https://%zz"))
}

func TestWriteError(t *testing.T) {
	t.Parallel()
	const cause = "the row of alice@acme.example is locked"
	core, logs := observer.New(zapcore.DebugLevel)
	log := zap.New(core)
	web := New(nil, apppages.New(webCaptcha{}, log), log)
	said := func(err error) webAnswer {
		w := httptest.NewRecorder()
		web.writeError(w, webAsk(http.MethodGet, apps.EndSessionPath+"?state=secret-state", ""), err)
		return webAnswer{status: w.Code, header: w.Header(), body: w.Body.String()}
	}

	refused := said(identity.Refuse(connect.CodeInvalidArgument, refusal.AppUnknown, "this request does not come from an app"))
	refused.told(t, http.StatusBadRequest, "this request does not come from an app")
	assert.NotContains(t, refused.body, "secret-state")
	lines := logs.TakeAll()
	require.Len(t, lines, 1)
	assert.Equal(t, zapcore.WarnLevel, lines[0].Level, "a refusal is no fault of ours")
	assert.Equal(t, string(refusal.AppUnknown), lines[0].ContextMap()["reason"])
	assert.NotContains(t, fmt.Sprint(lines[0].ContextMap()), "secret-state")

	fault := said(errors.New(cause))
	fault.told(t, http.StatusInternalServerError, "")
	assert.NotContains(t, fault.body, "alice")
	require.Equal(t, 1, logs.Len())
	assert.Equal(t, zapcore.ErrorLevel, logs.All()[0].Level)
	assert.Equal(t, cause, logs.All()[0].ContextMap()["error"])
}
