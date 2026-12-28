//go:build e2e || load

package ways

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/url"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/samlidp"
)

// appNobodyRegistered is the server of an app in a World with a product and no service.
func appNobodyRegistered(t testing.TB) *App {
	t.Helper()
	w := postWorld(t)
	w.Outside, w.Product.Host = newOutside(t), "auth.harbour.example"
	a := &App{w: w, product: w.Product, slug: "wiki", calls: map[string]int{}}
	a.site = &appSite{a: a, began: map[string]appBegan{}, inside: map[string]*appSession{}, taken: map[string]bool{}}
	a.Server = w.Outside.Serve("wiki.acme.example", appFront{a})
	a.Client = &pb.OIDCClient{ClientId: "wiki-1", Settings: &pb.OIDCClientSettings{Name: "Wiki"}}
	a.known.Store(&appKnows{id: "wiki-1", scopes: "openid", lasts: time.Hour})
	return a
}

// appSigned is a token with these headers and claims.
func appSigned(t testing.TB, by signingKey, header, claims map[string]any) string {
	t.Helper()
	token := gojwt.NewWithClaims(gojwt.SigningMethodRS256, gojwt.MapClaims(claims))
	token.Header["kid"] = by.id
	maps.Copy(token.Header, header)
	text, err := token.SignedString(by.key)
	require.NoError(t, err)
	return text
}

func TestAnAppsNameInAnAddress(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"Wiki": "wiki", "Deploy Board": "deploy-board", "  Q&A, 2nd try ": "q-a-2nd-try", "": "",
	} {
		assert.Equal(t, want, appSlug(name))
	}
}

func TestABrowserGoesWhereItIsSent(t *testing.T) {
	t.Parallel()
	a := appNobodyRegistered(t)
	answers := http.NewServeMux()
	answers.HandleFunc("/first", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, appCookie("__Host-first", "yes"))
		http.Redirect(w, r, "/form", http.StatusFound)
	})
	answers.HandleFunc("/form", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<form method="post" action="/took"><input name="word" value="four"></form><script>document.forms[0].submit();</script>`)
	})
	answers.HandleFunc("/took", func(w http.ResponseWriter, r *http.Request) {
		_, err := r.Cookie("__Host-first")
		if err != nil || r.Method != http.MethodPost || r.PostFormValue("word") != "four" || r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		_ = appShows(w, r, appShown{User: "u-1", Address: r.Header.Get(appNetworkHeader)})
	})
	answers.HandleFunc("/round", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/round", http.StatusFound) })
	answers.HandleFunc("/asks", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, a.atService(apps.SignInPath)+"?request_id=r-1", http.StatusFound)
	})
	server := a.w.Outside.Serve("plans.acme.example", answers)
	b := (&Device{w: a.w, Network: "203.0.113.7", Name: "Laptop"}).browser()

	page, err := b.opens(server.URL + "/first")
	require.NoError(t, err)
	who, err := page.shown()
	require.NoError(t, err, page.says())
	assert.Equal(t, appShown{Path: "/took", User: "u-1", Address: "203.0.113.7"}, who)
	assert.Equal(t, map[string]string{"__Host-first": "yes"}, page.given)

	page, err = b.opens(server.URL + "/asks")
	require.NoError(t, err)
	assert.Equal(t, "r-1", page.request, "a person decides there")
	_, err = page.shown()
	require.ErrorIs(t, err, errNoAppPage)

	_, err = b.opens(server.URL + "/round")
	assert.ErrorContains(t, err, "arrived nowhere")

	r, err := b.asks(server.URL+"/took", url.Values{"word": {"four"}}, page.at)
	require.NoError(t, err)
	assert.Equal(t, "cross-site", r.Header.Get("Sec-Fetch-Site"))
	page, err = b.sends(b.bare, r)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, page.status, "a request without the browser's cookies brought them")
}

func TestAnAppCallsFromSeveralServers(t *testing.T) {
	t.Parallel()
	a := appNobodyRegistered(t)
	from := map[string]int{}
	for range 2*callsOfOneServer + 1 {
		from[a.callsFrom(apps.TokenPath)]++
	}
	assert.Len(t, from, 3)
	assert.Equal(t, 2*callsOfOneServer+1, a.callsTo(apps.TokenPath))
	assert.Zero(t, a.callsTo(apps.KeysPath))

	a.away.Store(true)
	_, err := a.fetches(t.Context(), apps.KeysPath)
	require.ErrorIs(t, err, errAppAway)
	assert.Zero(t, a.callsTo(apps.KeysPath), "a call that went nowhere was counted")
}

func TestAnAppBelievesOnlyItsOwnIDTokens(t *testing.T) {
	t.Parallel()
	a := appNobodyRegistered(t)
	signs := newSigningKey(t)
	a.site.keys = []jwt.PublicKey{{KID: signs.id, Key: &signs.key.PublicKey}}
	a.away.Store(true) // So it finds no other key.
	now := a.w.Clock.Now()
	for name, c := range map[string]struct {
		header, claims map[string]any
		want           string
	}{
		"a right one":                    {},
		"for another app":                {claims: map[string]any{"aud": "plans-1"}, want: "invalid audience"},
		"for another app too":            {claims: map[string]any{"aud": []string{"wiki-1", "plans-1"}}, want: "for others too"},
		"that another app asked for":     {claims: map[string]any{"azp": "plans-1"}, want: "for others too"},
		"from somebody else":             {claims: map[string]any{"iss": "https://auth.other.example/oidc"}, want: "invalid issuer"},
		"that ran out just now":          {claims: map[string]any{"exp": now.Unix() - 1}}, // Its clock may be a minute off.
		"that ran out":                   {claims: map[string]any{"exp": now.Add(-2 * time.Minute).Unix()}, want: "expired"},
		"with another access token":      {claims: map[string]any{"at_hash": jwt.AccessTokenHash("another")}, want: "another access token"},
		"of no session":                  {claims: map[string]any{"sid": ""}, want: "in which session"},
		"with a key nobody has heard of": {header: map[string]any{"kid": "another"}, want: errAppAway.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			claims := map[string]any{
				"iss": a.issuer(), "aud": "wiki-1", "azp": "wiki-1", "sub": "u-1", "sid": "s-1", "iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(), "auth_time": now.Unix(), "at_hash": jwt.AccessTokenHash("access"),
			}
			maps.Copy(claims, c.claims)
			said, err := a.site.reads(t.Context(), appSigned(t, signs, c.header, claims), "access")
			if c.want != "" {
				assert.ErrorContains(t, err, c.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "u-1", said["sub"])
		})
	}
}

func TestAnAppBelievesOnlyNoticesForIt(t *testing.T) {
	t.Parallel()
	a := appNobodyRegistered(t)
	signs := newSigningKey(t)
	a.site.keys = []jwt.PublicKey{{KID: signs.id, Key: &signs.key.PublicKey}}
	now := a.w.Clock.Now()
	for name, c := range map[string]struct {
		header, claims map[string]any
		want           string
	}{
		"a right one":              {},
		"an ID token":              {header: map[string]any{"typ": "JWT"}, want: "no logout token"},
		"for another app":          {claims: map[string]any{"aud": "plans-1"}, want: "for another app"},
		"from somebody else":       {claims: map[string]any{"iss": "https://auth.other.example/oidc"}, want: "another issuer"},
		"with a nonce":             {claims: map[string]any{"nonce": "n-1"}, want: "has a nonce"},
		"of something else":        {claims: map[string]any{"events": map[string]any{}}, want: "the event of a logout"},
		"of no session":            {claims: map[string]any{"sid": ""}, want: "whose session"},
		"good for an hour":         {claims: map[string]any{"exp": now.Add(time.Hour).Unix()}, want: "more than two minutes"},
		"that ended before it was": {claims: map[string]any{"exp": now.Unix() - 1}, want: "or for none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			header := map[string]any{"typ": "logout+jwt"}
			maps.Copy(header, c.header)
			claims := map[string]any{
				"iss": a.issuer(), "aud": "wiki-1", "sub": "u-1", "sid": "s-1", "jti": "n-1", "iat": now.Unix(),
				"exp": now.Add(2 * time.Minute).Unix(), "events": map[string]any{backChannel: map[string]any{}},
			}
			maps.Copy(claims, c.claims)
			notice, err := a.site.noticeOf(t.Context(), appSigned(t, signs, header, claims))
			if c.want != "" {
				assert.ErrorContains(t, err, c.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, Notice{Session: "s-1", User: "u-1"}, notice.Notice)
			assert.Equal(t, "n-1", notice.id)
		})
	}
}

// appSAMLAlone is an app that speaks SAML, with a key of the service's and the certificates it publishes.
func appSAMLAlone(t testing.TB) (*appSAML, samlidp.KeyPair, []*x509.Certificate) {
	t.Helper()
	a := appNobodyRegistered(t)
	a.site.saml = newAppSAML(a)
	pair, err := samlidp.GenerateKeyPair("Harbour", a.w.Clock.Now(), Day)
	require.NoError(t, err)
	metadata, err := samlapp.Metadata(samlapp.About{
		EntityID: a.site.saml.service(), SSOURL: a.atService(apps.SAMLSSOPath), SLOURL: a.atService(apps.SAMLSLOPath),
		CertsDER: [][]byte{pair.CertDER},
	})
	require.NoError(t, err)
	shown, err := samlCertificates(metadata)
	require.NoError(t, err)
	require.Len(t, shown, 1)
	return a.site.saml, pair, shown
}

func TestASamlAppTakesOnlyTheAnswerToItsRequest(t *testing.T) {
	t.Parallel()
	s, pair, shown := appSAMLAlone(t)
	now := s.a.w.Clock.Now()
	entry := samlapp.Entry{
		EntityID: s.service(), Audience: s.entity(), ACSURL: s.a.Server.URL + appBack, InResponseTo: "_1", NameID: "u-1",
		Format: samlapp.FormatPersistent, SessionIndex: "s-1", SignedInMs: now.UnixMilli(), NowMs: now.UnixMilli(),
		EndsAtMs: now.Add(time.Hour).UnixMilli(), Attributes: []samlapp.Attribute{
			{Name: "email", Values: []string{"alice@acme.example"}}, {Name: "groups", Values: []string{"on-call", "design"}},
		},
	}
	reads := func(answer []byte, err error) (*appSession, error) {
		require.NoError(t, err)
		return s.reads(base64.StdEncoding.EncodeToString(answer), "_1", shown)
	}
	right, err := samlapp.Answer(entry, pair)
	in, err := reads(right, err)
	require.NoError(t, err)
	assert.Equal(t, appShown{User: "u-1", Address: "alice@acme.example"}, in.who)
	assert.Equal(t, "s-1", in.id)
	assert.True(t, in.until.Equal(now.Add(time.Hour)))
	assert.Equal(t, []string{"on-call", "design"}, in.said["groups"])
	_, err = reads(right, nil)
	assert.ErrorContains(t, err, "came before")

	for name, c := range map[string]struct {
		change func(*samlapp.Entry)
		want   string
	}{
		"for another app":     {func(e *samlapp.Entry) { e.Audience = "https://plans.acme.example/saml" }, "for another app"},
		"for another address": {func(e *samlapp.Entry) { e.ACSURL = "https://plans.acme.example/back" }, "for another address"},
		"to another request":  {func(e *samlapp.Entry) { e.InResponseTo = "_2" }, "to another request"},
		"from somebody else":  {func(e *samlapp.Entry) { e.EntityID = "https://auth.other.example/saml" }, "from somebody else"},
		"of an hour ago":      {func(e *samlapp.Entry) { e.NowMs -= time.Hour.Milliseconds() }, "not of now"},
		"of nobody":           {func(e *samlapp.Entry) { e.NameID = "" }, "does not say who"},
	} {
		wrong := entry
		c.change(&wrong)
		_, err := reads(samlapp.Answer(wrong, pair))
		assert.ErrorContains(t, err, c.want, name)
	}
	_, err = reads(samlapp.Refusal(s.service(), entry.ACSURL, "_1", samlapp.StatusRequester, now.UnixMilli(), pair))
	assert.ErrorContains(t, err, "lets nobody in")
	other, err := samlidp.GenerateKeyPair("Harbour", now, Day)
	require.NoError(t, err)
	_, err = reads(samlapp.Answer(entry, other))
	assert.ErrorContains(t, err, "did not sign it")
}

func TestASamlAppBelievesOnlyNoticesForIt(t *testing.T) {
	t.Parallel()
	s, pair, shown := appSAMLAlone(t)
	gone := samlapp.Gone{
		EntityID: s.service(), Destination: s.a.Server.URL + appSignedOut, NameID: "u-1", Format: samlapp.FormatPersistent,
		SessionIndex: "s-1", NowMs: s.a.w.Clock.Now().UnixMilli(),
	}
	reads := func(told []byte, err error) (appNotice, error) {
		require.NoError(t, err)
		top, err := samlTop(base64.StdEncoding.EncodeToString(told))
		require.NoError(t, err)
		asks, err := s.signedByService(top, shown)
		require.NoError(t, err)
		return s.noticeOf(asks)
	}
	notice, err := reads(samlapp.SignOut(gone, pair))
	require.NoError(t, err)
	assert.Equal(t, Notice{Session: "s-1", User: "u-1"}, notice.Notice)
	assert.NotEmpty(t, notice.id)

	for name, c := range map[string]struct {
		change func(*samlapp.Gone)
		want   string
	}{
		"for another app":    {func(g *samlapp.Gone) { g.Destination = "https://plans.acme.example/signed-out" }, "for another app"},
		"from somebody else": {func(g *samlapp.Gone) { g.EntityID = "https://auth.other.example/saml" }, "no sign-out of the service's"},
		"of no session":      {func(g *samlapp.Gone) { g.SessionIndex = "" }, "whose session"},
	} {
		wrong := gone
		c.change(&wrong)
		_, err := reads(samlapp.SignOut(wrong, pair))
		assert.ErrorContains(t, err, c.want, name)
	}
	_, err = reads(samlapp.SignedOut(s.service(), gone.Destination, "_1", gone.NowMs, pair))
	assert.ErrorContains(t, err, "no sign-out of the service's")
}

func TestASamlAppSignsWhatItAsks(t *testing.T) {
	t.Parallel()
	s, _, _ := appSAMLAlone(t)
	block, _ := pem.Decode([]byte(s.certificate))
	require.NotNil(t, block)
	certificate, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	// checked is the document of a request that the service finds signed by the app.
	checked := func(address string, err error) []byte {
		t.Helper()
		require.NoError(t, err)
		at, err := url.Parse(address)
		require.NoError(t, err)
		sent := samlapp.Sent{
			Message: at.Query().Get("SAMLRequest"), RelayState: at.Query().Get("RelayState"), Query: at.RawQuery,
			SigAlg: at.Query().Get("SigAlg"), Signature: at.Query().Get("Signature"),
		}
		assert.Equal(t, "state-1", sent.RelayState)
		document, err := samlapp.Unpack(sent)
		require.NoError(t, err)
		document, err = samlapp.Verify(sent, document, certificate)
		require.NoError(t, err)
		return document
	}
	asked, err := samlapp.ReadRequest(checked(s.asksToOpen("_1", "state-1")))
	require.NoError(t, err)
	assert.Equal(t, samlapp.Asked{
		ID: "_1", EntityID: s.entity(), ACSURL: s.a.Server.URL + appBack, Destination: s.a.atService(apps.SAMLSSOPath),
		IssuedAtMs: s.a.w.Clock.Now().UnixMilli(),
	}, asked)
	in := appSession{who: appShown{User: "u-1"}, id: "s-1", format: samlapp.FormatPersistent}
	leaving, err := samlapp.ReadLeaving(checked(s.asksToLeave("_2", "state-1", in)))
	require.NoError(t, err)
	assert.Equal(t, samlapp.Leaving{
		ID: "_2", EntityID: s.entity(), Destination: s.a.atService(apps.SAMLSLOPath), IssuedAtMs: s.a.w.Clock.Now().UnixMilli(),
		NameID: "u-1", SessionIndex: "s-1",
	}, leaving)
}

func TestAnAppKnowsWhatWasChanged(t *testing.T) {
	t.Parallel()
	w := New(t)
	acme := w.Company("Acme", w.Person("bob@acme.example"), "acme.example")
	admin := acme.Admin()
	a := admin.AddApp("Boards", pb.AppKind_APP_KIND_GATE)
	a.changed(admin, func(s *pb.OIDCClientSettings) { s.App.SessionSeconds = 600 })
	assert.EqualValues(t, 2, a.Client.GetRevision())
	assert.Equal(t, 10*time.Minute, a.known.Load().lasts)

	in, before := acme.Founder.Open(a), a.Secret
	answer := Do(w, admin.SetTenantApp, &pb.SetTenantAppRequest{
		TenantId: acme.ID, ClientId: a.Client.GetClientId(), ExpectedRevision: a.Client.GetRevision(), Settings: a.asSet(), NewSecret: true,
	})
	a.takes(answer.GetClient(), answer.GetClientSecret())
	assert.NotEqual(t, before, a.Secret)
	status, _ := in.Loads()
	assert.Equal(t, http.StatusOK, status, "the gate starts again with the new secret, and whoever was inside stays there")
}
