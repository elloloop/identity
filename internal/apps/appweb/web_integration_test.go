package appweb

import (
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// TestAClientLibraryGoesAllTheWay opens two apps with a library that another author wrote, which checks every answer by
// the standard and not by what this package means. It serves uc.appopen and uc.appout.
func TestAClientLibraryGoesAllTheWay(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice := b.person(t, webAccount)
	me := storetest.AccountID(b.ctx, webAccount)
	reader := b.library(t, b.app(t, store.ClientConfidential), rp.WithAuthStyle(webSecretInHeader))
	writer := b.library(t, b.app(t, store.ClientConfidential, webTold), rp.WithAuthStyle(webSecretInForm))

	first := b.opened(alice, t, reader)
	assert.Equal(t, me, first.IDTokenClaims.Subject)
	assert.Equal(t, webNonce, first.IDTokenClaims.Nonce)
	profile, err := rp.Userinfo[*oidc.UserInfo](t.Context(), first.AccessToken, first.TokenType, first.IDTokenClaims.Subject, reader)
	require.NoError(t, err)
	assert.Equal(t, []string{me, webName, webAddress}, []string{profile.Subject, profile.Name, profile.Email})

	other := b.opened(alice, t, writer)
	assert.Equal(t, me, other.IDTokenClaims.Subject)
	assert.Empty(t, other.RefreshToken, "an app that is told of a sign-out has nothing to renew")

	renewed, err := rp.RefreshTokens[*oidc.IDTokenClaims](t.Context(), reader, first.RefreshToken, "", "")
	require.NoError(t, err)
	assert.NotEqual(t, first.AccessToken, renewed.AccessToken)
	assert.NotEqual(t, first.RefreshToken, renewed.RefreshToken)
	assert.Equal(t, me, renewed.IDTokenClaims.Subject)
	assert.Equal(t, http.StatusUnauthorized, b.profile(t, first.AccessToken).status)
	assert.Equal(t, http.StatusOK, b.profile(t, renewed.AccessToken).status)

	back, err := rp.EndSession(t.Context(), reader, renewed.IDToken, webBye, webState, "", nil)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(back.String(), webBye+"?"), back.String())
	assert.Equal(t, webState, back.Query().Get("state"))
	for _, token := range []string{renewed.AccessToken, other.AccessToken} {
		assert.Equal(t, http.StatusUnauthorized, b.profile(t, token).status, "signing out in an app of the project is signing out of it")
	}
	_, err = rp.RefreshTokens[*oidc.IDTokenClaims](t.Context(), reader, renewed.RefreshToken, "", "")
	require.Error(t, err)

	b.settings.on.Store(false)
	for path, takes := range shapes {
		var form url.Values
		if !takes.get {
			form = webRenewForm(renewed.RefreshToken)
		}
		assert.Equal(t, http.StatusNotFound, webSend(t, b.browser(t), b.request(t, path, form)).status, path)
	}
	assert.Equal(t, http.StatusOK, b.get(t, apps.KeysPath).status, "every token of the project is checked with these keys")
}

func TestWhatIsNotTaken(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	b := newWebBench(t, cut.Into)
	alice := b.person(t, webAccount)
	app := b.app(t, store.ClientConfidential)
	off := b.app(t, store.ClientConfidential, func(r *apps.Registration) { r.Disabled = true })

	// Which of the three it was is nothing that a stranger may learn, so the page is the same one.
	unknown := b.get(t, webAuthorize(app, webWith("client_id", "somebody-else")))
	unknown.told(t, http.StatusBadRequest, "this request does not come from an app of this project")
	assert.Equal(t, unknown, webSamePage(b.get(t, webAuthorize(off)), unknown), "an app that is switched off")
	assert.Equal(t, unknown, webSamePage(b.get(t, webAuthorize(app, webWith("redirect_uri", app.back+"s"))), unknown), "one letter more")

	for word, change := range map[string]func(url.Values){
		"invalid_scope":         webWith("scope", "openid groups"),
		"invalid_request":       webWithout("code_challenge_method"),
		"request_not_supported": webWith("request", "eyJhbGciOiJub25lIn0.e30."),
		"login_required":        webWith("prompt", "none"),
	} {
		to := b.get(t, webAuthorize(app, change)).to(t)
		assert.True(t, strings.HasPrefix(to.String(), app.back+"?"), word)
		assert.Equal(t, []string{word, webState, b.server.URL + apps.IssuerPath},
			[]string{to.Query().Get("error"), to.Query().Get("state"), to.Query().Get("iss")})
	}

	code := b.code(alice, t, app)
	send := func(path string, form url.Values, change ...func(*http.Request)) webAnswer {
		r := b.request(t, path, form)
		r.SetBasicAuth(url.QueryEscape(app.id), url.QueryEscape(app.secret))
		for _, c := range change {
			c(r)
		}
		return webSend(t, b.browser(t), r)
	}
	with := func(name string, values ...string) url.Values {
		form := webCodeForm(app, code)
		form[name] = values
		return form
	}
	var statements atomic.Int64
	cut.When(func(string) storetest.Fate {
		statements.Add(1)
		return storetest.Answered
	})
	for name, tt := range map[string]struct {
		answer webAnswer
		status int
	}{
		"a code in an address": {send(apps.TokenPath+"?"+webCodeForm(app, code).Encode(), nil), http.StatusMethodNotAllowed},
		"a query beside the form": {
			send(apps.TokenPath+"?client_id="+url.QueryEscape(app.id), webCodeForm(app, code)), http.StatusBadRequest,
		},
		"two secrets in two headers": {
			send(apps.TokenPath, webCodeForm(app, code), func(r *http.Request) { r.Header.Add("Authorization", "Basic YTpi") }),
			http.StatusBadRequest,
		},
		"an app that is named twice": {send(apps.TokenPath, with("client_id", app.id, app.id)), http.StatusBadRequest},
		"a body of a megabyte":       {send(apps.TokenPath, with("more", strings.Repeat("x", 1<<20))), http.StatusBadRequest},
		"a grant of another kind":    {send(apps.TokenPath, with("grant_type", "client_credentials")), http.StatusBadRequest},
	} {
		assert.Equal(t, tt.status, tt.answer.status, name)
		assert.NotContains(t, tt.answer.body, code, name)
	}
	cut.When(nil)
	assert.Zero(t, statements.Load(), "each is refused by its shape alone")

	tokens := b.trade(t, app, webCodeForm(app, code)).tokens(t) // None of them spent it.
	require.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status)
	// The app renews, so what it was given is kept with its renewals.
	aged, err := b.db.Exec(b.ctx, "UPDATE app_renewals SET access_expires_at_ms = 1 WHERE access_sha256 IS NOT NULL")
	require.NoError(t, err)
	require.EqualValues(t, 1, aged.RowsAffected())
	over := b.profile(t, tokens.Access)
	assert.Equal(t, http.StatusUnauthorized, over.status)
	assert.Equal(t, `Bearer error="invalid_token"`, over.header.Get("WWW-Authenticate"))
}

// webSamePage returns an answer with the time it was given at taken from another, as nothing else may differ.
func webSamePage(answer, other webAnswer) webAnswer {
	answer.header.Set("Date", other.header.Get("Date"))
	return answer
}
