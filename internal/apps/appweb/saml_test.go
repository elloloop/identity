package appweb

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	webEntity   = "https://wiki.example.com/saml"
	webACS      = "https://wiki.example.com/acs"
	webSLO      = "https://wiki.example.com/signed-out"
	webRelay    = "/page?a=1&b=<2>"
	webSAMLTime = "2006-01-02T15:04:05Z"
	webRSA      = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
)

// webSpeaksSAML makes an app one that speaks SAML and knows a person by their id.
func webSpeaksSAML(r *apps.Registration) {
	r.Name, r.Kind = "Wiki", apps.KindSAML
	r.RedirectURIs, r.PostLogoutRedirectURIs, r.Scopes, r.RequirePKCE = nil, nil, nil, false
	r.SAML = &apps.SAMLSettings{EntityID: webEntity, ACSURLs: []string{webACS, webACS + "2"}, NameID: apps.NameIDAccount}
}

// webSigns gives such an app the certificate it signs with.
func webSigns(pair samlidp.KeyPair) func(*apps.Registration) {
	return func(r *apps.Registration) {
		r.SAML.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.CertDER}))
	}
}

// samlRequest is what the app says when it wants somebody let in. more is put among its attributes.
func (b *webBench) samlRequest(more string) string {
	return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="_` + identity.NewID() + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(webSAMLTime) + `"` +
		` Destination="` + b.server.URL + apps.SAMLSSOPath + `" ` + more + `>` +
		`<saml:Issuer>` + webEntity + `</saml:Issuer></samlp:AuthnRequest>`
}

// samlLeaving is what it says when somebody signs out in it.
func (b *webBench) samlLeaving(nameID, sessionIndex string) string {
	return `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="_` + identity.NewID() + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(webSAMLTime) + `"` +
		` Destination="` + b.server.URL + apps.SAMLSLOPath + `">` +
		`<saml:Issuer>` + webEntity + `</saml:Issuer>` +
		`<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">` + nameID + `</saml:NameID>` +
		`<samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex></samlp:LogoutRequest>`
}

// webQuery writes a message as an app puts it into an address, and signs it where the app has a key.
func webQuery(t *testing.T, document string, pair *samlidp.KeyPair) string {
	t.Helper()
	var packed bytes.Buffer
	w, err := flate.NewWriter(&packed, flate.DefaultCompression)
	require.NoError(t, err)
	_, err = w.Write([]byte(document))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	query := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(packed.Bytes())) + "&RelayState=" + url.QueryEscape(webRelay)
	if pair == nil {
		return query
	}
	query += "&SigAlg=" + url.QueryEscape(webRSA)
	key, err := x509.ParsePKCS8PrivateKey(pair.KeyDER)
	require.NoError(t, err)
	private, ok := key.(*rsa.PrivateKey)
	require.True(t, ok)
	digest := sha256.Sum256([]byte(query))
	signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return query + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))
}

// samlCode brings a request to the service, decides it as somebody, and returns the address the browser goes to for the answer.
func (b *webBench) samlCode(person context.Context, t *testing.T, browser *http.Client, pair *samlidp.KeyPair) string {
	t.Helper()
	asked := webSend(t, browser, b.request(t, apps.SAMLSSOPath+"?"+webQuery(t, b.samlRequest(""), pair), nil))
	require.Equal(t, http.StatusSeeOther, asked.status, asked.body)
	to := b.allow(person, t, asked.to(t).Query().Get("request_id"))
	require.Equal(t, apps.SAMLAnswerPath, to.Path)
	return to.RequestURI()
}

// webDocument reads the message out of a form that a page sends to an app.
func webDocument(t *testing.T, fields url.Values) string {
	t.Helper()
	document, err := base64.StdEncoding.DecodeString(fields.Get("SAMLResponse"))
	require.NoError(t, err)
	require.NotEmpty(t, document)
	return string(document)
}

func TestSAMLMetadata(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)

	b.get(t, apps.SAMLMetaPath).told(t, http.StatusServiceUnavailable, "the key that signs for this app cannot be used")

	b.keys.make(t)
	read := b.get(t, apps.SAMLMetaPath)
	assert.Equal(t, http.StatusOK, read.status)
	assert.Equal(t, "application/samlmetadata+xml", read.header.Get("Content-Type"))
	assert.Equal(t, "public, max-age=300", read.header.Get("Cache-Control"))
	assert.Contains(t, read.body, b.server.URL+apps.SAMLSSOPath)

	b.settings.samlOn.Store(false)
	for _, path := range []string{apps.SAMLMetaPath, apps.SAMLSSOPath, apps.SAMLSLOPath, apps.SAMLAnswerPath} {
		assert.Equal(t, http.StatusNotFound, b.get(t, path).status, path)
	}
	assert.Equal(t, http.StatusOK, b.get(t, apps.DiscoveryPath).status, "the other apps go on")
}

func TestSAMLSignIn(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	b.keys.make(t)
	b.app(t, store.ClientConfidential, webSpeaksSAML)

	inForm := func(document string) *http.Request {
		return b.request(t, apps.SAMLSSOPath, url.Values{
			"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(document))}, "RelayState": {webRelay},
		})
	}
	for name, r := range map[string]*http.Request{
		"in an address": b.request(t, apps.SAMLSSOPath+"?"+webQuery(t, b.samlRequest(""), nil), nil),
		"in a form":     inForm(b.samlRequest(`AssertionConsumerServiceURL="` + webACS + `2"`)),
	} {
		asked := webSend(t, b.browser(t), r)
		assert.Equal(t, http.StatusSeeOther, asked.status, name)
		assert.Equal(t, apps.SignInPath, asked.to(t).Path, name)
		assert.Len(t, asked.to(t).Query(), 1, name)
		cookie := asked.cookie(t, samlCookie)
		assert.True(t, cookie.Secure, name)
		assert.True(t, cookie.HttpOnly, name)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite, name)
		assert.Equal(t, int(samlCookieLasts.Seconds()), cookie.MaxAge, name)
		assert.NotContains(t, asked.header.Get("Location"), cookie.Value, name)
	}

	passive := webSend(t, b.browser(t), inForm(b.samlRequest(`IsPassive="true"`)))
	action, fields := passive.form(t)
	assert.Equal(t, webACS, action)
	assert.Equal(t, webRelay, fields.Get("RelayState"))
	assert.Contains(t, webDocument(t, fields), "NoPassive")
	assert.Empty(t, passive.header.Get("Set-Cookie"))

	for name, document := range map[string]string{
		"an app that is not there":      strings.ReplaceAll(b.samlRequest(""), webEntity, "https://elsewhere.example.com/saml"),
		"an address that is not its":    b.samlRequest(`AssertionConsumerServiceURL="https://elsewhere.example.com/acs"`),
		"a message of another kind":     b.samlLeaving("1", "1"),
		"something that is no SAML":     "hello",
		"a message with nothing at all": "",
	} {
		answer := webSend(t, b.browser(t), inForm(document))
		answer.told(t, http.StatusBadRequest, "")
		assert.NotContains(t, answer.body, "elsewhere", name)
		assert.Empty(t, answer.header.Get("Set-Cookie"), name)
	}
}

func TestSAMLAnswer(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	b.keys.make(t)
	b.app(t, store.ClientConfidential, webSpeaksSAML)
	browser := b.browser(t)
	path := b.samlCode(b.person(t, webAccount), t, browser, nil)

	b.get(t, path).told(t, http.StatusBadRequest, "start again from the app") // Another browser has no cookie.

	answer := webSend(t, browser, b.request(t, path, nil))
	action, fields := answer.form(t)
	assert.Equal(t, webACS, action)
	assert.Equal(t, webRelay, fields.Get("RelayState"))
	assert.Contains(t, webDocument(t, fields), "SessionIndex=")
	assert.Contains(t, answer.header.Get("Content-Security-Policy"), "form-action https://wiki.example.com;")
	assert.Equal(t, "no-store", answer.header.Get("Cache-Control"))
	assert.Negative(t, answer.cookie(t, samlCookie).MaxAge)

	webSend(t, browser, b.request(t, path, nil)).told(t, http.StatusBadRequest, "start again from the app")
}

func TestSAMLDeclined(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	b.keys.make(t)
	b.app(t, store.ClientConfidential, webSpeaksSAML)
	browser, alice := b.browser(t), b.person(t, webAccount)
	asked := webSend(t, browser, b.request(t, apps.SAMLSSOPath+"?"+webQuery(t, b.samlRequest(""), nil), nil))
	id := asked.to(t).Query().Get("request_id")
	shown, err := b.service.Authorization(alice, id)
	require.NoError(t, err)
	next, err := b.service.Decide(alice, id, shown.Revision, false)
	require.NoError(t, err)
	to, err := url.Parse(next)
	require.NoError(t, err)

	answer := webSend(t, browser, b.request(t, to.RequestURI(), nil))
	answer.told(t, http.StatusOK, "Nothing was sent to the app.")
	assert.NotContains(t, answer.body, "<form", "the app is sent no answer")
	assert.NotContains(t, answer.body, webEntity)
}

func TestSAMLSignOut(t *testing.T) {
	t.Parallel()
	index := regexp.MustCompile(`SessionIndex="([^"]+)"`)
	for name, tt := range map[string]struct {
		change   func(*apps.Registration)
		answered bool
	}{
		"an app that is answered":           {change: func(r *apps.Registration) { r.SignOutURL = webSLO }, answered: true},
		"an app that cannot be answered at": {change: func(*apps.Registration) {}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newWebBench(t)
			b.keys.make(t)
			pair := webPair(t)
			b.app(t, store.ClientConfidential, webSpeaksSAML, webSigns(pair), tt.change)
			alice, browser := b.person(t, webAccount), b.browser(t)
			_, fields := webSend(t, browser, b.request(t, b.samlCode(alice, t, browser, &pair), nil)).form(t)
			session := index.FindStringSubmatch(webDocument(t, fields))
			require.Len(t, session, 2)

			leaving := webQuery(t, b.samlLeaving(identity.CallerOf(alice).UserID, session[1]), &pair)
			answer := b.get(t, apps.SAMLSLOPath+"?"+leaving)
			if tt.answered {
				action, back := answer.form(t)
				assert.Equal(t, webSLO, action)
				assert.Equal(t, webRelay, back.Get("RelayState"))
				assert.Contains(t, webDocument(t, back), "LogoutResponse")
			} else {
				assert.Equal(t, http.StatusSeeOther, answer.status)
				assert.Equal(t, apps.SignedOutPath, answer.to(t).Path)
			}
			row, err := store.NewSessions(b.db).Get(b.ctx, identity.CallerOf(alice).SID)
			require.NoError(t, err)
			assert.NotZero(t, row.RevokedAtMs, "a project's app signs the person out of the project")
		})
	}

	t.Run("a response to a word of ours", func(t *testing.T) {
		t.Parallel()
		b := newWebBench(t)
		b.keys.make(t)
		answer := b.get(t, apps.SAMLSLOPath+"?SAMLResponse=PHg%2BPC94Pg%3D%3D")
		assert.Equal(t, http.StatusOK, answer.status)
		assert.Empty(t, answer.body)
		b.get(t, apps.SAMLSLOPath+"?SAMLRequest=PHg%2BPC94Pg%3D%3D").told(t, http.StatusBadRequest, "")
	})
}

// webAtApp is a request as the mux hands it on where its address has an app's client id.
func webAtApp(r *http.Request, clientID string) *http.Request {
	r.SetPathValue("app", clientID)
	return r
}

// The addresses of a company's app, over HTTP: the client id in them reaches the service.
func TestSAMLAddressesOfACompanysApp(t *testing.T) {
	t.Parallel()
	b := newWebBench(t)
	b.keys.make(t)
	tenantID := "acme-" + identity.ProjectOf(b.ctx).ID
	require.NoError(t, store.NewTenants(b.db).Add(b.ctx, identity.Tenant{
		ID: tenantID, ProjectID: identity.ProjectOf(b.ctx).ID, Name: "Acme", Status: "claimed",
		CreatedAtMs: identity.NowMs(), UpdatedAtMs: identity.NowMs(),
	}))
	registration := apps.Registration{Lines: []identity.AppAccess{{WhoKind: apps.WhoEveryone, AppRole: "reader"}}}
	webSpeaksSAML(&registration)
	made, _, err := b.service.SetTenantApp(b.ctx, apps.TenantApp{
		TenantID: tenantID, Type: store.ClientConfidential, Registration: registration,
	})
	require.NoError(t, err)
	after := "/" + made.Client.ID

	read := b.get(t, apps.SAMLMetaPath+after)
	require.Equal(t, http.StatusOK, read.status, read.body)
	assert.Contains(t, read.body, `entityID="`+b.server.URL+apps.SAMLMetaPath+after+`"`)
	assert.Contains(t, read.body, b.server.URL+apps.SAMLSSOPath+after)
	assert.Contains(t, read.body, b.server.URL+apps.SAMLSLOPath+after)
	b.get(t, apps.SAMLMetaPath+"/oidc_unknown").told(t, http.StatusNotFound, "")

	asks := strings.Replace(b.samlRequest(""), apps.SAMLSSOPath+`"`, apps.SAMLSSOPath+after+`"`, 1)
	asked := b.get(t, apps.SAMLSSOPath+after+"?"+webQuery(t, asks, nil))
	assert.Equal(t, http.StatusSeeOther, asked.status, asked.body)
	posted := webSend(t, b.browser(t), b.request(t, apps.SAMLSSOPath+after, url.Values{
		"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(asks))},
	}))
	assert.Equal(t, http.StatusSeeOther, posted.status, posted.body)
	b.get(t, apps.SAMLSSOPath+"?"+webQuery(t, b.samlRequest(""), nil)).told(t, http.StatusBadRequest, "")

	b.settings.samlOn.Store(false)
	for _, path := range []string{apps.SAMLMetaPath, apps.SAMLSSOPath, apps.SAMLSLOPath} {
		assert.Equal(t, http.StatusNotFound, b.get(t, path+after).status, path)
	}
}

func TestSentBy(t *testing.T) {
	t.Parallel()
	const query = "SAMLRequest=a%2Bb&RelayState=%2Fpage&SigAlg=rsa&Signature=c%3d"
	for name, tt := range map[string]struct {
		r    *http.Request
		want samlapp.Sent
	}{
		"in an address": {
			webAsk(http.MethodGet, apps.SAMLSSOPath+"?"+query, ""),
			samlapp.Sent{Message: "a+b", RelayState: "/page", Query: query, SigAlg: "rsa", Signature: "c="},
		},
		"in a form": {
			webAsk(http.MethodPost, apps.SAMLSSOPath, "SAMLRequest=a%2Bb&RelayState=%2Fpage"),
			samlapp.Sent{Message: "a+b", RelayState: "/page"},
		},
		"in a form with a signature beside it": {
			webAsk(http.MethodPost, apps.SAMLSSOPath, query),
			samlapp.Sent{Message: "a+b", RelayState: "/page"},
		},
		"in a form with one in the address": {
			webAsk(http.MethodPost, apps.SAMLSSOPath+"?SAMLRequest=other&Signature=c", "RelayState=%2Fpage"),
			samlapp.Sent{RelayState: "/page"},
		},
		"at the address of a company's app": {
			webAtApp(webAsk(http.MethodGet, apps.SAMLSSOPath+"/oidc_a?"+query, ""), "oidc_a"),
			samlapp.Sent{App: "oidc_a", Message: "a+b", RelayState: "/page", Query: query, SigAlg: "rsa", Signature: "c="},
		},
		"in a form at that address": {
			webAtApp(webAsk(http.MethodPost, apps.SAMLSSOPath+"/oidc_a", "SAMLRequest=a%2Bb"), "oidc_a"),
			samlapp.Sent{App: "oidc_a", Message: "a+b"},
		},
	} {
		require.NoError(t, tt.r.ParseForm(), name)
		assert.Equal(t, tt.want, sentBy(tt.r), name)
	}
}
