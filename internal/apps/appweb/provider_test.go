package appweb

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// webLocations finds the addresses that a SAML document names.
var webLocations = regexp.MustCompile(` Location="([^"]+)"`)

func TestMount(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	b.keys.make(t)

	var says map[string]any
	discovery := b.get(t, apps.DiscoveryPath)
	require.Equal(t, http.StatusOK, discovery.status, discovery.body)
	require.NoError(t, json.Unmarshal([]byte(discovery.body), &says))
	named := []string{apps.DiscoveryPath, apps.SAMLMetaPath, apps.SAMLAnswerPath}
	for name, value := range says {
		if strings.HasSuffix(name, "_endpoint") {
			address, ok := value.(string)
			require.True(t, ok, name)
			named = append(named, strings.TrimPrefix(address, b.server.URL))
		}
	}
	metadata := b.get(t, apps.SAMLMetaPath)
	require.Equal(t, http.StatusOK, metadata.status, metadata.body)
	locations := webLocations.FindAllStringSubmatch(metadata.body, -1)
	require.NotEmpty(t, locations)
	for _, location := range locations {
		named = append(named, strings.TrimPrefix(location[1], b.server.URL))
	}

	for _, path := range []string{apps.AuthorizePath, apps.TokenPath, apps.UserInfoPath, apps.EndSessionPath, apps.SAMLSSOPath, apps.SAMLSLOPath} {
		assert.Contains(t, named, path, "one of the two documents names it")
	}
	for _, path := range named {
		assert.NotEqual(t, http.StatusNotFound, b.get(t, path).status, path)
		assert.Equal(t, http.StatusNotFound, b.get(t, path+"x").status, path+"x")
		assert.Equal(t, http.StatusNotFound, b.get(t, path+"/").status, path+"/")
	}
}

func TestProvider(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice := b.person(t, webAccount)
	reader := b.library(t, b.app(t, store.ClientConfidential), rp.WithAuthStyle(webSecretInHeader))

	tokens := b.opened(alice, t, reader)
	profile, err := rp.Userinfo[*oidc.UserInfo](t.Context(), tokens.AccessToken, tokens.TokenType, tokens.IDTokenClaims.Subject, reader)
	require.NoError(t, err)
	assert.Equal(t, webName, profile.Name)

	renewed, err := rp.RefreshTokens[*oidc.IDTokenClaims](t.Context(), reader, tokens.RefreshToken, "", "")
	require.NoError(t, err)
	assert.NotEqual(t, tokens.AccessToken, renewed.AccessToken)

	next, err := rp.EndSession(t.Context(), reader, renewed.IDToken, "https://reader.example.com/bye", webState, "", nil)
	require.NoError(t, err)
	assert.Equal(t, "reader.example.com", next.Host)
	assert.Equal(t, http.StatusUnauthorized, b.profile(t, renewed.AccessToken).status)

	b.settings.on.Store(false)
	for path, form := range map[string]url.Values{
		apps.DiscoveryPath: nil, apps.AuthorizePath: nil, apps.UserInfoPath: nil, apps.EndSessionPath: nil,
		apps.TokenPath: webRenewForm(renewed.RefreshToken),
	} {
		off := webSend(t, b.browser(t), b.request(t, path, form))
		assert.Equal(t, http.StatusNotFound, off.status, path)
	}
}

func TestWhileOn(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	for name, tt := range map[string]struct {
		oidc, saml       bool
		opens, opensSAML bool
	}{
		"nothing":     {},
		"no SAML":     {oidc: true, opens: true},
		"both":        {oidc: true, saml: true, opens: true, opensSAML: true},
		"SAML of off": {saml: true},
	} {
		b.settings.on.Store(tt.oidc)
		b.settings.samlOn.Store(tt.saml)
		web := New(b.service, nil, nil)
		for saml, opens := range map[bool]bool{false: tt.opens, true: tt.opensSAML} {
			w := httptest.NewRecorder()
			web.whileOn(saml, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }).
				ServeHTTP(w, webAsk(http.MethodGet, apps.DiscoveryPath, "").WithContext(b.ctx))
			want := http.StatusNotFound
			if opens {
				want = http.StatusTeapot
			}
			assert.Equal(t, want, w.Code, name)
		}
	}
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	says, err := client.Discover(t.Context(), b.server.URL+apps.IssuerPath, b.server.Client())
	require.NoError(t, err)
	assert.Equal(t, b.server.URL+apps.TokenPath, says.TokenEndpoint)
	assert.Equal(t, b.server.URL+apps.KeysPath, says.JwksURI)

	read := b.get(t, apps.DiscoveryPath)
	assert.Equal(t, http.StatusOK, read.status)
	assert.Equal(t, "application/json", read.header.Get("Content-Type"))
	assert.Equal(t, "public, max-age=300", read.header.Get("Cache-Control"))
	assert.Empty(t, read.header.Get("Pragma"))

	b.settings.on.Store(false)
	off := b.get(t, apps.DiscoveryPath)
	assert.Equal(t, http.StatusNotFound, off.status)
	assert.Equal(t, "no-store", off.header.Get("Cache-Control"))
}

func TestVerifyAuthRequest(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	app := b.app(t, store.ClientConfidential)

	t.Run("a request that is kept leads to the page", func(t *testing.T) {
		t.Parallel()
		asked := b.get(t, webAuthorize(app))
		assert.Equal(t, http.StatusFound, asked.status)
		to := asked.to(t)
		assert.Equal(t, apps.SignInPath, to.Path)
		assert.NotEmpty(t, to.Query().Get("request_id"))
		assert.Len(t, to.Query(), 1, "the page is told which request it is about, and nothing of what was in it")
	})
	t.Run("as a form it is the same", func(t *testing.T) {
		t.Parallel()
		_, query, _ := strings.Cut(webAuthorize(app), "?")
		form, err := url.ParseQuery(query)
		require.NoError(t, err)
		asked := webSend(t, b.browser(t), b.request(t, apps.AuthorizePath, form))
		assert.Equal(t, apps.SignInPath, asked.to(t).Path)
	})
	for name, tt := range map[string]struct {
		change func(url.Values)
		word   string
	}{
		"a scope the app has not": {webWith("scope", "openid groups"), "invalid_scope"},
		"no scope for signing in": {webWith("scope", "profile"), "invalid_scope"},
		"another response":        {webWith("response_type", "token"), "unsupported_response_type"},
		"without S256":            {webWithout("code_challenge_method"), "invalid_request"},
		"without a challenge":     {webWithout("code_challenge"), "invalid_request"},
		"a request object":        {webWith("request", "eyJhbGciOiJub25lIn0.e30."), "request_not_supported"},
		"an empty request object": {webWith("request", ""), "request_not_supported"},
		"a request elsewhere":     {webWith("request_uri", "https://reader.example.com/request"), "request_not_supported"},
		"no page may be shown":    {webWith("prompt", "none"), "login_required"},
	} {
		t.Run(name+" goes back to the app", func(t *testing.T) {
			t.Parallel()
			asked := b.get(t, webAuthorize(app, tt.change))
			assert.Equal(t, http.StatusFound, asked.status)
			to := asked.to(t)
			assert.Equal(t, "reader.example.com", to.Host)
			assert.Equal(t, tt.word, to.Query().Get("error"))
			assert.Equal(t, webState, to.Query().Get("state"))
			assert.Equal(t, b.server.URL+apps.IssuerPath, to.Query().Get("iss"))
			assert.Empty(t, to.Query().Get("code"))
		})
	}
	for name, change := range map[string]func(url.Values){
		"an unknown app":             webWith("client_id", "somebody-else"),
		"no app":                     webWithout("client_id"),
		"another address":            webWith("redirect_uri", "https://reader.example.com/callback2"),
		"no address":                 webWithout("redirect_uri"),
		"a state that is too long":   webWith("state", strings.Repeat("x", 20<<10)),
		"an address that is no text": webWith("redirect_uri", "https://reader.example.com/%zz"),
	} {
		t.Run(name+" is told to the person", func(t *testing.T) {
			t.Parallel()
			asked := b.get(t, webAuthorize(app, change))
			assert.Equal(t, http.StatusBadRequest, asked.status)
			assert.Empty(t, asked.header.Get("Location"))
			assert.Contains(t, asked.header.Get("Content-Type"), "text/html")
			assert.NotContains(t, asked.body, "reader.example.com")
		})
	}
	t.Run("a call without what the app sent is a fault", func(t *testing.T) {
		t.Parallel()
		_, err := protocol{apps: b.service, log: zap.NewNop()}.VerifyAuthRequest(b.ctx, &op.Request[oidc.AuthRequest]{Data: &oidc.AuthRequest{}})
		require.ErrorIs(t, err, oidc.ErrServerError())
	})
}

// webStranger is a client that is no app.
type webStranger struct{ op.Client }

func TestAuthorize(t *testing.T) {
	t.Parallel()
	const page = "https://auth.example.com/auth/oidc?request_id=1"
	ask := func(client op.Client) (*op.Redirect, error) {
		return protocol{}.Authorize(t.Context(), &op.ClientRequest[oidc.AuthRequest]{Client: client})
	}

	to, err := ask(party{next: page})
	require.NoError(t, err)
	assert.Equal(t, page, to.URL)

	for name, client := range map[string]op.Client{
		"a client of another type": webStranger{}, "no client": nil, "an app that goes nowhere": party{},
	} {
		to, err := ask(client)
		require.Error(t, err, name)
		assert.Nil(t, to, name)
		w := httptest.NewRecorder()
		op.WriteError(w, webAsk(http.MethodGet, apps.AuthorizePath, ""), err, nil)
		assert.Equal(t, http.StatusInternalServerError, w.Code, name)
	}
}

func TestVerifyClient(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice := b.person(t, webAccount)
	reader := b.app(t, store.ClientConfidential)
	open := b.app(t, store.ClientPublic)

	// said sends a code that is good, and the ways an app may say who it is.
	said := func(t *testing.T, app webApp, header [2]string, fields map[string]string) webAnswer {
		t.Helper()
		form := webCodeForm(app, b.code(alice, t, app))
		for name, value := range fields {
			form.Set(name, value)
		}
		r := b.request(t, apps.TokenPath, form)
		if header != [2]string{} {
			r.SetBasicAuth(header[0], header[1])
		}
		return webSend(t, b.browser(t), r)
	}
	for name, tt := range map[string]struct {
		app    webApp
		header [2]string
		fields map[string]string
	}{
		"by the header": {app: reader, header: [2]string{reader.id, reader.secret}},
		"by the form":   {app: reader, fields: map[string]string{"client_id": reader.id, "client_secret": reader.secret}},
		"a public app":  {app: open, fields: map[string]string{"client_id": open.id}},
	} {
		answer := said(t, tt.app, tt.header, tt.fields)
		assert.Equal(t, http.StatusOK, answer.status, name+": "+answer.body)
	}
	for name, tt := range map[string]struct {
		app    webApp
		header [2]string
		fields map[string]string
	}{
		"a wrong secret in the header":    {app: reader, header: [2]string{reader.id, "wrong"}},
		"a wrong secret in the form":      {app: reader, fields: map[string]string{"client_id": reader.id, "client_secret": "wrong"}},
		"no secret where there is one":    {app: reader, fields: map[string]string{"client_id": reader.id}},
		"a secret where there is none":    {app: open, fields: map[string]string{"client_id": open.id, "client_secret": "made up"}},
		"an app that is not there":        {app: reader, header: [2]string{"somebody-else", reader.secret}},
		"an assertion beside the secret":  {app: reader, header: [2]string{reader.id, reader.secret}, fields: map[string]string{"client_assertion": "e30"}},
		"an assertion in place of secret": {app: reader, fields: map[string]string{"client_id": reader.id, "client_assertion_type": oidc.ClientAssertionTypeJWTAssertion, "client_assertion": "e30"}},
	} {
		answer := said(t, tt.app, tt.header, tt.fields)
		assert.Equal(t, http.StatusUnauthorized, answer.status, name)
		assert.Equal(t, "invalid_client", webWord(t, []byte(answer.body)), name)
		assert.NotEmpty(t, answer.header.Get("WWW-Authenticate"), name)
	}

	b.tries.over.Store(true)
	many := said(t, reader, [2]string{reader.id, "wrong"}, nil)
	assert.Equal(t, http.StatusTooManyRequests, many.status)
	assert.Equal(t, "temporarily_unavailable", webWord(t, []byte(many.body)))
	assert.Equal(t, http.StatusOK, said(t, reader, [2]string{reader.id, reader.secret}, nil).status, "the right secret never waits")

	// refusedHere answers an assertion before the engine does. This holds where a request comes by another way.
	_, err := protocol{apps: b.service, log: zap.NewNop()}.VerifyClient(b.ctx, &op.Request[op.ClientCredentials]{
		Data: &op.ClientCredentials{ClientID: reader.id, ClientSecret: reader.secret, ClientAssertion: "e30"},
	})
	require.ErrorIs(t, err, oidc.ErrInvalidClient())
}

func TestUnauthenticated(t *testing.T) {
	t.Parallel()
	assert.True(t, unauthenticated(errWebSessionOver))
	assert.False(t, unauthenticated(nil))
	assert.False(t, unauthenticated(errors.New("the database is gone")))
	assert.False(t, unauthenticated(&apps.ProtocolError{Code: "invalid_scope"}))
}

func TestCodeExchange(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice := b.person(t, webAccount)
	renews, told := b.app(t, store.ClientConfidential), b.app(t, store.ClientConfidential, webTold)

	code := b.code(alice, t, renews)
	first := b.trade(t, renews, webCodeForm(renews, code))
	assert.Equal(t, "no-store", first.header.Get("Cache-Control"))
	tokens := first.tokens(t)
	assert.Equal(t, oidc.BearerToken, tokens.Type)
	assert.NotEmpty(t, tokens.ID)
	assert.NotEmpty(t, tokens.Refresh)
	assert.Positive(t, tokens.Seconds)
	assert.ElementsMatch(t, []string{"openid", "profile", "email"}, strings.Fields(tokens.Scope))
	require.Equal(t, http.StatusOK, b.profile(t, tokens.Access).status)

	twice := b.trade(t, renews, webCodeForm(renews, code))
	assert.Equal(t, http.StatusBadRequest, twice.status)
	assert.Equal(t, "invalid_grant", webWord(t, []byte(twice.body)))
	assert.NotContains(t, twice.body, code)
	assert.Equal(t, http.StatusUnauthorized, b.profile(t, tokens.Access).status, "a code that came twice has leaked")

	assert.Empty(t, b.tokens(alice, t, told).Refresh, "it is told when the session ends, and has nothing to renew")

	another := b.trade(t, told, webCodeForm(renews, b.code(alice, t, renews)))
	assert.Equal(t, "invalid_grant", webWord(t, []byte(another.body)))

	_, err := protocol{apps: b.service, log: b.log}.CodeExchange(b.ctx, &op.ClientRequest[oidc.AccessTokenRequest]{
		Request: &op.Request[oidc.AccessTokenRequest]{Data: &oidc.AccessTokenRequest{}}, Client: webStranger{},
	})
	require.ErrorIs(t, err, oidc.ErrServerError())
	assert.Equal(t, 1, b.logs.FilterMessage("an app could not be answered").Len(), "a fault, and none of the refusals before it")
}

func TestRefreshToken(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice, bob := b.person(t, webAccount), b.person(t, webOther)
	reader, writer := b.app(t, store.ClientConfidential), b.app(t, store.ClientConfidential)

	first := b.tokens(alice, t, reader)
	second := b.trade(t, reader, webRenewForm(first.Refresh)).tokens(t)
	assert.NotEqual(t, first.Access, second.Access)
	assert.NotEqual(t, first.Refresh, second.Refresh)
	assert.NotEmpty(t, second.ID)
	assert.Equal(t, http.StatusOK, b.profile(t, second.Access).status)
	assert.Equal(t, http.StatusUnauthorized, b.profile(t, first.Access).status)

	narrower := webRenewForm(second.Refresh)
	narrower.Set("scope", "openid email")
	third := b.trade(t, reader, narrower).tokens(t)

	for name, tt := range map[string]struct {
		app    webApp
		change func(url.Values)
		word   string
	}{
		"a wider scope":         {reader, webWith("scope", "openid groups"), "invalid_scope"},
		"another app's token":   {writer, webWithout("scope"), "invalid_grant"},
		"a token of nobody's":   {reader, webWith("refresh_token", "made-up"), "invalid_grant"},
		"an access token":       {reader, webWith("refresh_token", third.Access), "invalid_grant"},
		"a token that is empty": {reader, webWith("refresh_token", ""), "invalid_request"},
	} {
		form := webRenewForm(third.Refresh)
		tt.change(form)
		answer := b.trade(t, tt.app, form)
		assert.Equal(t, http.StatusBadRequest, answer.status, name)
		assert.Equal(t, tt.word, webWord(t, []byte(answer.body)), name)
	}
	fourth := b.trade(t, reader, webRenewForm(third.Refresh)).tokens(t)

	theirs := b.tokens(bob, t, reader)
	b.leave(alice, t)
	over := b.trade(t, reader, webRenewForm(fourth.Refresh))
	assert.Equal(t, http.StatusBadRequest, over.status)
	assert.Equal(t, "invalid_grant", webWord(t, []byte(over.body)))
	b.trade(t, reader, webRenewForm(theirs.Refresh)).tokens(t) // Nobody else is signed out.

	_, err := protocol{apps: b.service, log: zap.NewNop()}.RefreshToken(b.ctx, &op.ClientRequest[oidc.RefreshTokenRequest]{
		Request: &op.Request[oidc.RefreshTokenRequest]{Data: &oidc.RefreshTokenRequest{}}, Client: webStranger{},
	})
	require.ErrorIs(t, err, oidc.ErrServerError())
}

func TestUserInfo(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	alice := b.person(t, webAccount)
	app := b.app(t, store.ClientConfidential)
	tokens := b.tokens(alice, t, app)

	var claims map[string]any
	right := b.profile(t, tokens.Access)
	require.Equal(t, http.StatusOK, right.status, right.body)
	require.NoError(t, json.Unmarshal([]byte(right.body), &claims))
	assert.Equal(t, storetest.AccountID(b.ctx, webAccount), claims["sub"])
	assert.Equal(t, webName, claims["name"])
	assert.Equal(t, webAddress, claims["email"])
	assert.Equal(t, "reader", claims["app_role"])

	posted := webSend(t, b.browser(t), b.request(t, apps.UserInfoPath, url.Values{"access_token": {tokens.Access}}))
	assert.JSONEq(t, right.body, posted.body)

	own, err := b.signer.SignClaims(b.ctx, map[string]any{"sub": storetest.AccountID(b.ctx, webAccount), "email": webAddress})
	require.NoError(t, err)
	for name, token := range map[string]string{
		"a token of this service's own": own, "an id token": tokens.ID, "a renewal token": tokens.Refresh, "no token of anybody's": "made-up",
	} {
		answer := b.profile(t, token)
		assert.Equal(t, http.StatusUnauthorized, answer.status, name)
		assert.Equal(t, "invalid_token", webWord(t, []byte(answer.body)), name)
		assert.Equal(t, `Bearer error="invalid_token"`, answer.header.Get("WWW-Authenticate"), name)
		assert.NotContains(t, answer.body, token, name)
	}
	lines := b.logs.FilterMessage(refusal.MsgRPC).FilterField(zap.String("reason", string(refusal.AppSessionEnded))).All()
	require.Len(t, lines, 4, "each has a line that says why")
	assert.Equal(t, apps.UserInfoPath, lines[0].ContextMap()["path"])
	none := b.profile(t, "")
	assert.Equal(t, http.StatusUnauthorized, none.status)
	assert.Equal(t, "Bearer", none.header.Get("WWW-Authenticate"))

	b.leave(alice, t)
	ended := b.profile(t, tokens.Access)
	assert.Equal(t, http.StatusUnauthorized, ended.status)
	assert.NotContains(t, ended.body, webAddress)
}

func TestTokensOut(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		issued apps.Issued
		want   string
	}{
		"an app that renews": {
			apps.Issued{AccessToken: "a", IDToken: "i", RenewalToken: "r", Scope: "openid email", ExpiresIn: 300},
			`{"access_token":"a","token_type":"Bearer","refresh_token":"r","expires_in":300,"id_token":"i","scope":"openid email"}`,
		},
		"an app that is told": {
			apps.Issued{AccessToken: "a", IDToken: "i", Scope: "openid", ExpiresIn: 3600},
			`{"access_token":"a","token_type":"Bearer","expires_in":3600,"id_token":"i","scope":"openid"}`,
		},
	} {
		written, err := json.Marshal(tokensOut(tt.issued).Data)
		require.NoError(t, err, name)
		assert.JSONEq(t, tt.want, string(written), name)
	}
}
