package apps

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps/samlapp"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// errSAML is what a part that a test breaks fails with.
var errSAML = errors.New("the test broke this")

func TestAbout(t *testing.T) {
	t.Parallel()

	t.Run("on", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		about, pair, err := b.about(b.ctx, "", "")
		require.NoError(t, err)
		assert.Equal(t, samlapp.About{
			EntityID: "https://auth.example.com/saml/metadata", SSOURL: "https://auth.example.com/saml/sso",
			SLOURL: "https://auth.example.com/saml/slo", CertsDER: [][]byte{samlOurs().CertDER},
		}, about)
		assert.Equal(t, samlOurs(), pair)
	})

	t.Run("a company's app has addresses of its own, under the company's own key", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		app, _ := b.ofCompany(t, acme, samlApp())
		about, pair, err := b.about(b.ctx, acme, app.Client.ID)
		require.NoError(t, err)
		cert := b.certOf(t, acme)
		assert.NotEqual(t, samlOurs().CertDER, cert)
		assert.Equal(t, samlapp.About{
			EntityID: "https://auth.example.com/saml/metadata/" + app.Client.ID,
			SSOURL:   "https://auth.example.com/saml/sso/" + app.Client.ID,
			SLOURL:   "https://auth.example.com/saml/slo/" + app.Client.ID, CertsDER: [][]byte{cert},
		}, about)
		assert.Equal(t, cert, pair.CertDER)
	})

	t.Run("a company without a key signs with no other", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.logs.TakeAll()
		about, pair, err := b.about(b.ctx, acme, "oidc_abc")
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, about)
		assert.Empty(t, pair)
		lines := b.logs.FilterMessage("no SAML key to sign with").All()
		require.Len(t, lines, 1)
		assert.Equal(t, acme, lines[0].ContextMap()["tenant_id"])
	})

	t.Run("off", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		for name, provider := range map[string]Provider{
			"for every app": {SAMLOn: true}, "for SAML apps": {On: true}, "for both": {},
		} {
			b.settings.provider = provider
			about, pair, err := b.about(b.ctx, "", "")
			ownersRefused(t, err, connect.CodeNotFound, refusal.AppProviderOff)
			assert.Empty(t, about, name)
			assert.Empty(t, pair, name)
		}
	})

	t.Run("settings or an origin that cannot be read", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.d.Origins = tokensOrigin{fault: errSAML}
		_, _, err := b.about(b.ctx, "", "")
		require.ErrorIs(t, err, errSAML)
		b.settings.fault = errSAML
		_, _, err = b.about(b.ctx, "", "")
		require.ErrorIs(t, err, errSAML)
	})

	t.Run("no key, and one that cannot be unsealed", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		refuses := func() {
			t.Helper()
			b.logs.TakeAll()
			about, pair, err := b.about(b.ctx, "", "")
			ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
			assert.Empty(t, about)
			assert.Empty(t, pair)
			lines := b.logs.FilterMessage("no SAML key to sign with").All()
			require.Len(t, lines, 1, "whoever runs the host hears of it")
			assert.Equal(t, b.project(), lines[0].ContextMap()["project_id"])
		}
		b.keys.loses(newSAMLSecret())
		refuses()
		b.keys.sealed = map[string]string{}
		refuses()
	})

	t.Run("two certificates within the overlap, the new one first, and one after it", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.signsWith(t, SAMLKey{Pair: samlOurs(), RetiringCertDER: samlBefore().CertDER, RetiringUntilMs: ownersNow + ownersDay})
		publishes := func(certs ...[]byte) {
			t.Helper()
			about, pair, err := b.about(b.ctx, "", "")
			require.NoError(t, err)
			assert.Equal(t, certs, about.CertsDER)
			assert.Equal(t, samlOurs(), pair)
		}
		publishes(samlOurs().CertDER, samlBefore().CertDER)
		b.clock.Store(ownersNow + ownersDay - 1)
		publishes(samlOurs().CertDER, samlBefore().CertDER)
		b.clock.Store(ownersNow + ownersDay)
		publishes(samlOurs().CertDER)
	})
}

func TestSAMLMetadata(t *testing.T) {
	t.Parallel()

	t.Run("an app's library reads it", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		us := b.library(t).IDPMetadata
		assert.Equal(t, samlUs, us.EntityID)
		require.Len(t, us.IDPSSODescriptors, 1)
		for _, service := range us.IDPSSODescriptors[0].SingleSignOnServices {
			assert.Equal(t, ownersOrigin+SAMLSSOPath, service.Location)
		}
		for _, service := range us.IDPSSODescriptors[0].SingleLogoutServices {
			assert.Equal(t, ownersOrigin+SAMLSLOPath, service.Location)
		}
		assert.Equal(t, [][]byte{samlOurs().CertDER}, samlPublished(t, us))
	})

	t.Run("off", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.settings.provider.SAMLOn = false
		document, err := b.SAMLMetadata(b.ctx, "")
		ownersRefused(t, err, connect.CodeNotFound, refusal.AppProviderOff)
		assert.Empty(t, document)
	})

	t.Run("no key", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.keys.sealed = map[string]string{}
		document, err := b.SAMLMetadata(b.ctx, "")
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, document)
	})
}

func TestEverySAMLAppIsShownWithTheAddressItIsGiven(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme := b.company(t, "Acme")
	own, _, err := b.CreateClient(b.ctx, "", store.ClientConfidential, ownersWiki(samlApp()))
	require.NoError(t, err)
	theirs, _ := b.ofCompany(t, acme, samlApp())
	oidc, _ := b.ofCompany(t, acme, ownersNamed("Boards"))
	shown := func() (addresses []string) {
		t.Helper()
		listed, err := b.statuses(b.ctx, []Registered{own.Registered, theirs, oidc})
		require.NoError(t, err)
		for _, app := range listed {
			addresses = append(addresses, app.SAMLMetadataURL)
		}
		return addresses
	}
	assert.Equal(t, []string{b.library(t).IDPMetadata.EntityID, b.libraryOf(t, theirs).IDPMetadata.EntityID, ""}, shown())
	added, _, err := b.SetTenantApp(b.ctx, ownersNew(b.company(t, "Beta"), samlApp()))
	require.NoError(t, err)
	assert.Equal(t, []string{samlUs, samlUsFor(added.Registered)}, []string{own.SAMLMetadataURL, added.SAMLMetadataURL},
		"whoever adds one is told at once")

	// The list is shown all the same where there is nothing to give a SAML app.
	b.d.Origins = tokensOrigin{}
	assert.Equal(t, []string{"", "", ""}, shown())
	b.d.Origins = tokensOrigin{fault: errSAML}
	_, err = b.statuses(b.ctx, []Registered{own.Registered})
	require.ErrorIs(t, err, errSAML)
	_, err = b.statuses(b.ctx, []Registered{oidc})
	require.NoError(t, err, "nobody asks for it on behalf of an app of another kind")
	b.settings.provider.SAMLOn = false
	assert.Equal(t, []string{"", "", ""}, shown())
	b.settings.fault = errSAML
	_, err = b.statuses(b.ctx, []Registered{theirs})
	require.ErrorIs(t, err, errSAML)
}

func TestSAMLMetadataOfACompanysApp(t *testing.T) {
	t.Parallel()

	t.Run("names the app's own addresses, switched off or not", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		on, _ := b.ofCompany(t, acme, samlApp())
		off, _ := b.ofCompany(t, acme, samlApp(), ownersNamed("Old"), func(r *Registration) {
			r.SAML.EntityID = "https://old.example.com/saml"
		}, ownersOff)
		cert := b.certOf(t, acme)
		for _, app := range []Registered{on, off} {
			us := b.libraryOf(t, app).IDPMetadata
			assert.Equal(t, samlUsFor(app), us.EntityID)
			require.Len(t, us.IDPSSODescriptors, 1)
			require.NotEmpty(t, us.IDPSSODescriptors[0].SingleSignOnServices)
			for _, service := range us.IDPSSODescriptors[0].SingleSignOnServices {
				assert.Equal(t, ownersOrigin+SAMLSSOPath+"/"+app.Client.ID, service.Location)
			}
			require.NotEmpty(t, us.IDPSSODescriptors[0].SingleLogoutServices)
			for _, service := range us.IDPSSODescriptors[0].SingleLogoutServices {
				assert.Equal(t, ownersOrigin+SAMLSLOPath+"/"+app.Client.ID, service.Location)
			}
			assert.Equal(t, [][]byte{cert}, samlPublished(t, us))
		}
	})

	t.Run("there is none for what is no SAML app of a company", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		own, _ := b.own(t, samlApp())
		oidc, _ := b.ofCompany(t, acme, ownersNamed("Boards"))
		for name, clientID := range map[string]string{
			"an app of the project": own.Client.ID, "an app that speaks OIDC": oidc.Client.ID,
			"an unknown app": clientPrefix + strings.Repeat("a", 26), "no id at all": "nobody",
		} {
			t.Log(name)
			document, err := b.SAMLMetadata(b.ctx, clientID)
			ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
			assert.Empty(t, document)
		}
	})

	t.Run("off, no key, and a store that fails", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		app, _ := b.ofCompany(t, b.company(t, "Acme"), samlApp())
		askingLoses(t, cut, func() error {
			document, err := b.SAMLMetadata(b.ctx, app.Client.ID)
			assert.Equal(t, err == nil, document != nil)
			return err
		})
		b.d.Seals = service.NewProjectSecretVault(nil)
		_, err := b.SAMLMetadata(b.ctx, app.Client.ID)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		b.settings.provider.SAMLOn = false
		_, err = b.SAMLMetadata(b.ctx, app.Client.ID)
		ownersRefused(t, err, connect.CodeNotFound, refusal.AppProviderOff)
	})
}

// Two companies use one product that calls itself the same at both, and trusts one issuer for each.
func TestSAMLAppsOfTwoCompanies(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme, beta := b.company(t, "Acme"), b.company(t, "Beta")
	alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	b.joins(t, bob, beta, identity.RoleMember, "bob@beta.example")
	ours, _ := b.ofCompany(t, acme, samlApp())
	theirs, _ := b.ofCompany(t, beta, samlApp())
	answer := func(app Registered, p ownersHuman) Post {
		t.Helper()
		post, err := b.SAMLAnswer(b.ctx, b.decided(t, b.enters(t, app, p, p.id)), samlBrowser)
		require.NoError(t, err)
		return post
	}

	in, err := samlTakes(t, b.libraryOf(t, ours), answer(ours, alice), "_one")
	require.NoError(t, err)
	assert.Equal(t, samlUsFor(ours), in.Issuer.Value)

	forged := answer(theirs, bob)
	_, err = samlTakes(t, b.libraryOf(t, theirs), forged, "_one")
	require.NoError(t, err, "it is a good answer of the other company's issuer")
	assert.NotEqual(t, b.certOf(t, acme), b.certOf(t, beta))
	_, err = samlTakes(t, b.libraryOf(t, ours), forged, "_one")
	require.Error(t, err)

	// Many apps check the certificate and not the issuer. One that was given the other company's address and entity id,
	// and trusts our certificate alone, takes no answer of theirs.
	careless := b.libraryOf(t, theirs)
	careless.IDPMetadata.IDPSSODescriptors[0].KeyDescriptors = b.libraryOf(t, ours).IDPMetadata.IDPSSODescriptors[0].KeyDescriptors
	_, err = samlTakes(t, careless, forged, "_one")
	var invalid *saml.InvalidResponseError
	require.ErrorAs(t, err, &invalid)
	require.NotErrorIs(t, invalid.PrivateErr, saml.ErrIssuerMismatch, "it is the signature that it refuses")

	t.Run("a refusal comes from the app's issuer too", func(t *testing.T) {
		asking := samlTo(ours, samlWith(t, samlAsking, ` ID="_one"`, ` ID="_one" IsPassive="true"`))
		_, refused, _, err := b.SAMLStart(b.ctx, samlAt(ours, samlInForm(asking)), samlNetwork)
		require.NoError(t, err)
		require.NotNil(t, refused)
		says := samlReads[saml.Response](t, refused.Value, b.certOf(t, acme))
		require.NotNil(t, says.Issuer)
		assert.Equal(t, samlUsFor(ours), says.Issuer.Value)
	})
}

func TestSAMLNamed(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme, beta := b.company(t, "Acme"), b.company(t, "Beta")
	ours, _ := b.ofCompany(t, acme, samlApp())
	theirs, _ := b.ofCompany(t, beta, samlApp())
	named := func(entityID string) func(*Registration) {
		return func(r *Registration) { r.SAML.EntityID = entityID }
	}
	other, _ := b.ofCompany(t, beta, samlApp(), named("https://other.example.com/saml"))
	off, _ := b.ofCompany(t, acme, samlApp(), named("https://old.example.com/saml"), ownersOff)
	oidc, _ := b.ofCompany(t, acme, ownersNamed("Boards"))
	start := func(sent samlapp.Sent) (string, error) {
		redirect, _, _, err := b.SAMLStart(b.ctx, sent, samlNetwork)
		return redirect, err
	}
	mine := samlInForm(samlTo(ours, samlAsking))

	redirect, err := start(samlAt(ours, mine))
	require.NoError(t, err)
	assert.Equal(t, ours.Client.ID, b.waiting(t, redirect).ClientID)

	_, err = start(samlAt(theirs, mine))
	ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
	assert.Equal(t, []string{invalidRequest}, b.refusals(theirs), "it names another app's address")

	unknown := clientPrefix + strings.Repeat("a", 26)
	said := noSuchApp().Error()
	for name, clientID := range map[string]string{
		"at the plain address":        "",
		"at an app of another name":   other.Client.ID,
		"at an app that is off":       off.Client.ID,
		"at an app that speaks OIDC":  oidc.Client.ID,
		"at an app that is not there": unknown,
		"at what is no id of any app": "nobody",
	} {
		t.Log(name)
		sent := mine
		sent.App = clientID
		_, err := start(sent)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown)
		assert.EqualError(t, err, said)
	}

	// The project's own app of that name has the plain address, and no other.
	own, _ := b.own(t, samlApp())
	redirect, err = start(samlInForm(samlAsking))
	require.NoError(t, err)
	assert.Equal(t, own.Client.ID, b.waiting(t, redirect).ClientID)
	_, err = start(samlAt(own, samlInForm(samlTo(own, samlAsking))))
	ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown)
	assert.EqualError(t, err, said)
}

// samlPublished returns the certificates that a document about this service names, in its order.
func samlPublished(t *testing.T, us *saml.EntityDescriptor) [][]byte {
	t.Helper()
	require.Len(t, us.IDPSSODescriptors, 1)
	var certs [][]byte
	for _, key := range us.IDPSSODescriptors[0].KeyDescriptors {
		require.Len(t, key.KeyInfo.X509Data.X509Certificates, 1)
		der, err := base64.StdEncoding.DecodeString(key.KeyInfo.X509Data.X509Certificates[0].Data)
		require.NoError(t, err)
		certs = append(certs, der)
	}
	return certs
}

func TestSAMLStart(t *testing.T) {
	t.Parallel()

	t.Run("a request is kept, and the browser goes to the page that asks", func(t *testing.T) {
		t.Parallel()
		signing := samlWikis()
		for name, c := range map[string]struct {
			app  func(*Registration)
			sent samlapp.Sent
		}{
			"signed, in a form":                         {samlApp(samlSigning), samlInForm(samlSigned(t, signing, samlAsking))},
			"signed, in an address":                     {samlApp(samlSigning), samlInAddress(t, &signing, samlAsking)},
			"unsigned, in a form":                       {samlApp(), samlInForm(samlAsking)},
			"unsigned, in an address":                   {samlApp(), samlInAddress(t, nil, samlAsking)},
			"signed by an app that gave no certificate": {samlApp(), samlInForm(samlSigned(t, samlOthers(), samlAsking))},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newSAMLBench(t)
				app, _ := b.own(t, c.app)
				redirect, refused, browser, err := b.SAMLStart(b.ctx, c.sent, samlNetwork)
				require.NoError(t, err)
				assert.Nil(t, refused)
				require.NotEmpty(t, browser)

				row := b.waiting(t, redirect)
				assert.Equal(t, store.OIDCRequest{
					ProjectID: b.project(), ID: row.ID, ClientID: app.Client.ID, ClientRevision: app.Client.Revision,
					RedirectURI: samlACS, Scopes: []string{}, MaxAgeSec: -1, CreatedAtMs: ownersNow,
					ExpiresAtMs: ownersNow + 10*ownersMinute, RetainUntilMs: ownersNow + 10*ownersMinute,
					Status: store.RequestPending, AMR: []string{}, Revision: 1,
					RequesterDigest: requester(app.Client.ID, samlNetwork), SAML: row.SAML,
				}, row)
				var repeats samlRequest
				require.NoError(t, json.Unmarshal(row.SAML, &repeats))
				assert.Equal(t, samlRequest{ID: "_one", RelayState: samlPage, Browser: digest(browser)}, repeats)
				assert.NotContains(t, string(row.SAML), browser, "only a digest of what the browser holds is kept")
				assert.Empty(t, b.refusals(app))
			})
		}
	})

	t.Run("a signature that is missing or wrong", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp(samlSigning))
		others := samlOthers()
		messages := []samlapp.Sent{
			samlInForm(samlAsking), samlInAddress(t, nil, samlAsking),
			samlInForm(samlSigned(t, others, samlAsking)), samlInAddress(t, &others, samlAsking),
			samlInForm(samlWith(t, samlSigned(t, samlWikis(), samlAsking), samlACS, samlACS2)),
		}
		for i, sent := range messages {
			redirect, refused, browser, err := b.SAMLStart(b.ctx, sent, samlNetwork)
			ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSecretWrong)
			assert.Empty(t, redirect, i)
			assert.Nil(t, refused, "nothing is sent to anybody for a message nobody signed")
			assert.Empty(t, browser, i)
		}
		assert.Zero(t, b.requests(t))
		assert.Equal(t, []string{"secret", "secret", "secret", "secret", "secret"}, b.refusals(app))
	})

	t.Run("where the answer goes", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		asked := ` AssertionConsumerServiceURL="` + samlACS + `"`
		for change, want := range map[string]string{
			"": samlACS,
			` AssertionConsumerServiceURL="` + samlACS2 + `"`: samlACS2,
			` AssertionConsumerServiceIndex="1"`:              samlACS2, //nolint:gocritic // An attribute stands after a blank.
		} {
			redirect, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlWith(t, samlAsking, asked, change)), samlNetwork)
			require.NoError(t, err, change)
			assert.Equal(t, want, b.waiting(t, redirect).RedirectURI, change)
		}
		kept := b.requests(t)

		_, refused, _, err := b.SAMLStart(b.ctx, samlInForm(samlWith(t, samlAsking, samlACS, "https://wiki.example.com/other")), samlNetwork)
		got := ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown)
		assert.Equal(t, noSuchApp().Error(), got.Say, "as an app that nobody registered is answered")
		assert.Nil(t, refused, "nothing is sent to an address that is not the app's")
		assert.Equal(t, kept, b.requests(t))
		assert.Equal(t, []string{invalidRequest}, b.refusals(app))
	})

	t.Run("an app that wants nobody shown anything is told that nobody comes", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		redirect, refused, browser, err := b.SAMLStart(b.ctx, samlInForm(samlWith(t, samlAsking, ` ID="_one"`, ` ID="_one" IsPassive="true"`)), samlNetwork)
		require.NoError(t, err)
		assert.Empty(t, redirect)
		assert.Empty(t, browser)
		require.NotNil(t, refused)
		assert.Equal(t, samlACS, refused.Action)
		assert.Equal(t, samlPage, refused.RelayState)
		says := samlReads[saml.Response](t, refused.Value, samlOurs().CertDER)
		assert.Equal(t, "_one", says.InResponseTo)
		assert.Zero(t, b.requests(t))
		assert.Equal(t, []string{"login_required"}, b.refusals(app))
	})

	t.Run("an app that wants a new sign-in", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp())
		redirect, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlWith(t, samlAsking, ` ID="_one"`, ` ID="_one" ForceAuthn="1"`)), samlNetwork)
		require.NoError(t, err)
		assert.Zero(t, b.waiting(t, redirect).MaxAgeSec)
	})

	t.Run("the same request twice gives two that are decided each by itself", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp())
		first, _, one, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		require.NoError(t, err)
		second, _, two, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		require.NoError(t, err)
		assert.NotEqual(t, one, two)
		assert.NotEqual(t, b.waiting(t, first).ID, b.waiting(t, second).ID)
	})

	t.Run("too many that wait", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.d.Limits.Requests = store.RequestLimits{PerClient: 5, PerRequester: 1}
		app, _ := b.own(t, samlApp())
		_, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		require.NoError(t, err)
		_, _, browser, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		ownersRefused(t, err, connect.CodeResourceExhausted, refusal.AppRequestsTooMany)
		assert.Empty(t, browser)
		_, _, _, err = b.SAMLStart(b.ctx, samlInForm(samlAsking), "198.51.100.9")
		require.NoError(t, err, "another network has a share of its own")
		assert.Equal(t, []string{"temporarily_unavailable"}, b.refusals(app))
	})

	t.Run("off, and from nowhere", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp())
		_, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), "")
		ownersRefused(t, err, connect.CodeUnavailable, refusal.AppNetworkUnknown)
		b.settings.provider.SAMLOn = false
		_, _, _, err = b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		ownersRefused(t, err, connect.CodeNotFound, refusal.AppProviderOff)
		assert.Zero(t, b.requests(t))
	})

	t.Run("a store that fails sends the browser nowhere", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		b.own(t, samlApp())
		askingLoses(t, cut, func() error {
			redirect, refused, browser, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
			assert.Nil(t, refused)
			assert.Equal(t, err == nil, redirect != "")
			assert.Equal(t, err == nil, browser != "")
			return err
		})
	})
}

func TestSAMLTaken(t *testing.T) {
	t.Parallel()

	t.Run("a message that nobody can be let in by", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		with := func(change func(*samlapp.Sent)) samlapp.Sent {
			sent := samlInForm(samlAsking)
			change(&sent)
			return sent
		}
		changed := func(change ...string) samlapp.Sent { return samlInForm(samlWith(t, samlAsking, change...)) }
		relays := func(state string) samlapp.Sent {
			return with(func(s *samlapp.Sent) { s.RelayState = state })
		}
		for name, c := range map[string]struct {
			sent   samlapp.Sent
			reason refusal.Reason
			noted  bool
		}{
			"no message":                     {with(func(s *samlapp.Sent) { s.Message = "" }), refusal.AppRequestUnknown, false},
			"no document":                    {samlInForm("a word"), refusal.AppRequestUnknown, false},
			"another message":                {samlInForm(samlSaying), refusal.AppRequestUnknown, false},
			"a relay state that is too long": {relays(strings.Repeat("a", maxRelayStateBytes+1)), refusal.AppStateInvalid, false},
			"a relay state that is no text":  {relays("\xff"), refusal.AppStateInvalid, false},
			"a relay state with a zero":      {relays("a\x00b"), refusal.AppStateInvalid, false},
			"an app nobody registered":       {changed(samlWiki+"<", "https://other.example.com<"), refusal.AppUnknown, false},
			"one made too long ago":          {changed("T08:00:00Z", "T07:54:59Z"), refusal.AppRequestUnknown, true},
			"one made at a time to come":     {changed("T08:00:00Z", "T08:01:01Z"), refusal.AppRequestUnknown, true},
			"one for another service":        {changed(ownersOrigin, "https://auth.other.example"), refusal.AppRequestUnknown, true},
			"one for the page of sign-outs":  {changed(SAMLSSOPath, SAMLSLOPath), refusal.AppRequestUnknown, true},
		} {
			b.logs.TakeAll()
			redirect, refused, browser, err := b.SAMLStart(b.ctx, c.sent, samlNetwork)
			got := ownersRefused(t, err, connect.CodeInvalidArgument, c.reason)
			assert.NotContains(t, got.Say, "example", "%s: the answer repeats nothing of the message", name)
			assert.Empty(t, redirect, name)
			assert.Nil(t, refused, name)
			assert.Empty(t, browser, name)
			if c.noted {
				assert.Equal(t, []string{invalidRequest}, b.refusals(app), name)
			} else {
				assert.Empty(t, b.logs.All(), "%s: no app is named yet", name)
			}
		}
		assert.Zero(t, b.requests(t))
	})

	t.Run("what is just within the limits", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp())
		longest := samlInForm(samlWith(t, samlAsking, ` Destination="https://auth.example.com/saml/sso"`, ""))
		longest.RelayState = strings.Repeat("a", maxRelayStateBytes)
		_, _, _, err := b.SAMLStart(b.ctx, longest, samlNetwork)
		require.NoError(t, err, "an app that signs nothing need not say where its message goes")
		none := samlInForm(samlAsking)
		none.RelayState = ""
		_, _, _, err = b.SAMLStart(b.ctx, none, samlNetwork)
		require.NoError(t, err)
	})

	t.Run("a signed message says where it goes", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp(samlSigning))
		nowhere := samlWith(t, samlAsking, ` Destination="https://auth.example.com/saml/sso"`, "")
		_, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlSigned(t, samlWikis(), nowhere)), samlNetwork)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		assert.Equal(t, []string{invalidRequest}, b.refusals(app))
	})

	t.Run("an app that is off is no app", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp(), ownersOff)
		_, _, _, err := b.SAMLStart(b.ctx, samlInForm(samlAsking), samlNetwork)
		got := ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown)
		assert.Equal(t, noSuchApp().Error(), got.Say)
	})
}

func TestSAMLCertificate(t *testing.T) {
	t.Parallel()
	settings := SAMLSettings{}
	samlSigning(&settings)
	cert, err := samlCertificate("\n " + settings.CertificatePEM + "\n\n")
	require.NoError(t, err)
	assert.True(t, samlWikis().cert.Equal(cert))
	for name, text := range map[string]string{
		"no PEM": "a certificate", "no certificate": "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----",
	} {
		cert, err := samlCertificate(text)
		require.Error(t, err, name)
		assert.Nil(t, cert, name)
	}
}

func TestSAMLSettingsOf(t *testing.T) {
	t.Parallel()
	want := SAMLSettings{EntityID: samlWiki, ACSURLs: []string{samlACS}, NameID: NameIDAddress}
	raw, err := json.Marshal(want)
	require.NoError(t, err)
	got, err := samlSettingsOf(identity.App{SAML: raw})
	require.NoError(t, err)
	assert.Equal(t, want, got)
	_, err = samlSettingsOf(identity.App{SAML: json.RawMessage(`[`)})
	require.Error(t, err)
}

func TestACSFor(t *testing.T) {
	t.Parallel()
	app := SAMLSettings{ACSURLs: []string{samlACS, samlACS2}}
	for name, c := range map[string]struct {
		asked samlapp.Asked
		want  string
	}{
		"neither takes the first":              {samlapp.Asked{}, samlACS},
		"the first address":                    {samlapp.Asked{ACSURL: samlACS}, samlACS},
		"the second address":                   {samlapp.Asked{ACSURL: samlACS2}, samlACS2},
		"the first place":                      {samlapp.Asked{ACSIndex: "0"}, samlACS},
		"the second place":                     {samlapp.Asked{ACSIndex: "1"}, samlACS2},
		"past the end":                         {samlapp.Asked{ACSIndex: "2"}, ""},
		"before the start":                     {samlapp.Asked{ACSIndex: "-1"}, ""},
		"no number":                            {samlapp.Asked{ACSIndex: "first"}, ""},
		"both, even of one and the same":       {samlapp.Asked{ACSURL: samlACS, ACSIndex: "0"}, ""},
		"an address nobody registered":         {samlapp.Asked{ACSURL: "https://other.example.com/acs"}, ""},
		"an address with more after it":        {samlapp.Asked{ACSURL: samlACS + "/more"}, ""},
		"an address with another case in it":   {samlapp.Asked{ACSURL: "https://wiki.example.com/ACS"}, ""},
		"an address with a port that is usual": {samlapp.Asked{ACSURL: "https://wiki.example.com:443/acs"}, ""},
	} {
		got, registered := acsFor(c.asked, app)
		assert.Equal(t, c.want, got, name)
		assert.Equal(t, c.want != "", registered, name)
	}
	_, registered := acsFor(samlapp.Asked{}, SAMLSettings{})
	assert.False(t, registered, "an app without an address")
}

func TestSAMLAnswer(t *testing.T) {
	t.Parallel()
	over := func(t *testing.T, post Post, err error) {
		t.Helper()
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		assert.Empty(t, post)
	}

	t.Run("an app's library takes it, by the person's id", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@acme.example")
		b.group(t, "", "Makers", alice)
		app, _ := b.own(t, samlApp())
		session := b.enters(t, app, alice, alice.id)
		post, err := b.SAMLAnswer(b.ctx, b.decided(t, session), samlBrowser)
		require.NoError(t, err)
		assert.Equal(t, samlACS, post.Action)
		assert.Equal(t, "SAMLResponse", post.Field)
		assert.Equal(t, samlPage, post.RelayState)

		in, err := samlTakes(t, b.library(t), post, "_one")
		require.NoError(t, err)
		assert.Equal(t, samlUs, in.Issuer.Value)
		assert.Equal(t, alice.id, in.Subject.NameID.Value)
		assert.Equal(t, samlapp.FormatPersistent, in.Subject.NameID.Format)
		assert.Equal(t, map[string][]string{
			"name": {"alice"}, "email": {"alice@acme.example"}, "app_role": {"Viewer"}, "groups": {"Makers"},
		}, samlTold(in))
		require.Len(t, in.Conditions.AudienceRestrictions, 1)
		assert.Equal(t, samlWiki, in.Conditions.AudienceRestrictions[0].Audience.Value)
		require.Len(t, in.AuthnStatements, 1)
		statement := in.AuthnStatements[0]
		assert.Equal(t, session.ID, statement.SessionIndex)
		assert.Equal(t, ownersNow-ownersMinute, statement.AuthnInstant.UnixMilli())
		require.NotNil(t, statement.SessionNotOnOrAfter)
		assert.Equal(t, session.ExpiresAtMs, statement.SessionNotOnOrAfter.UnixMilli())
		require.NotNil(t, statement.AuthnContext.AuthnContextClassRef)
		assert.Contains(t, statement.AuthnContext.AuthnContextClassRef.Value, "PasswordProtectedTransport")
	})

	t.Run("by the person's address, and with two steps", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@acme.example")
		app, _ := b.own(t, samlApp(samlByAddress))
		code := b.decided(t, b.enters(t, app, alice, "alice@acme.example"), func(row *store.OIDCRequest) {
			row.AMR = []string{"mfa", "otp", "pwd"}
		})
		post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		require.NoError(t, err)
		in, err := samlTakes(t, b.library(t), post, "_one")
		require.NoError(t, err)
		assert.Equal(t, "alice@acme.example", in.Subject.NameID.Value)
		assert.Equal(t, samlapp.FormatEmail, in.Subject.NameID.Format)
		require.NotNil(t, in.AuthnStatements[0].AuthnContext.AuthnContextClassRef)
		assert.Contains(t, in.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value, "mfa")
	})

	t.Run("by an address, for somebody whose address no app is told", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@acme.example")
		app, _ := b.own(t, samlApp(samlByAddress))
		code := b.decided(t, b.enters(t, app, alice, "alice@acme.example"))
		b.ways(func(w *identity.ProjectWays) { w.AddressInTokens = false })
		post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppNoAddress)
		assert.Empty(t, post)
	})

	t.Run("the page read again gives no second answer, and ends nothing", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		session := b.enters(t, app, alice, alice.id)
		code := b.decided(t, session)
		_, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		require.NoError(t, err)
		post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		over(t, post, err)
		b.stillInside(t, session)
	})

	t.Run("two at once get one answer", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		code := b.decided(t, b.enters(t, app, alice, alice.id))
		answer := func() error {
			_, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
			return err
		}
		errs := ownersAtOnce(answer, answer)
		if errs[0] != nil {
			errs[0], errs[1] = errs[1], errs[0]
		}
		require.NoError(t, errs[0])
		over(t, Post{}, errs[1])
	})

	t.Run("another browser gets nothing, and takes nothing from the right one", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		code := b.decided(t, b.enters(t, app, alice, alice.id))
		for _, browser := range []string{"another one", "", digest(samlBrowser)} {
			post, err := b.SAMLAnswer(b.ctx, code, browser)
			over(t, post, err)
		}
		_, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		require.NoError(t, err)
	})

	t.Run("a code that is good for a minute", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		session := b.enters(t, app, alice, alice.id)
		first, second := b.decided(t, session), b.decided(t, session)
		b.clock.Store(ownersNow + ownersMinute - 1)
		_, err := b.SAMLAnswer(b.ctx, first, samlBrowser)
		require.NoError(t, err)
		b.clock.Store(ownersNow + ownersMinute)
		post, err := b.SAMLAnswer(b.ctx, second, samlBrowser)
		over(t, post, err)
	})

	t.Run("codes that open nothing", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		session := b.enters(t, app, alice, alice.id)
		for name, code := range map[string]string{
			"none":                      "",
			"unknown":                   codePrefix + "unknown",
			"revoked":                   b.decided(t, session, func(row *store.OIDCRequest) { row.RevokedAtMs = ownersNow }),
			"an app's that speaks OIDC": b.decided(t, session, func(row *store.OIDCRequest) { row.SAML = nil }),
			"another app's session":     b.decided(t, session, func(row *store.OIDCRequest) { row.AppSessionID = "another" }),
		} {
			post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
			t.Log(name)
			over(t, post, err)
		}
	})

	t.Run("the right to be inside ended in between", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme, samlApp())
		session := b.enters(t, app, alice, alice.id)
		first, second := b.decided(t, session), b.decided(t, session)

		_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), TenantID: acme, UserID: alice.id}, EndedLeft)
		require.NoError(t, err)
		post, err := b.SAMLAnswer(b.ctx, first, samlBrowser)
		over(t, post, err)

		// The same where the session is gone and the app session is found a moment before it ends too.
		_, err = b.db.Exec(b.ctx, `UPDATE app_sessions SET ended_at_ms = 0, ended_why = '' WHERE project_id = $1`, b.project())
		require.NoError(t, err)
		_, err = store.NewSessions(b.db).End(b.ctx, []string{alice.sid}, EndedSignedOut, b.now())
		require.NoError(t, err)
		post, err = b.SAMLAnswer(b.ctx, second, samlBrowser)
		over(t, post, err)
	})

	t.Run("an app of the project is answered with the project's key, beside companies that have theirs", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme := b.company(t, "Acme")
		b.ofCompany(t, acme, samlApp())
		own, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		post, err := b.SAMLAnswer(b.ctx, b.decided(t, b.enters(t, own, alice, alice.id)), samlBrowser)
		require.NoError(t, err)
		_, err = samlTakes(t, b.library(t), post, "_one")
		require.NoError(t, err)
		assert.Equal(t, [][]byte{samlOurs().CertDER}, samlPublished(t, b.library(t).IDPMetadata))
	})

	t.Run("a key that fails spends no code", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		code := b.decided(t, b.enters(t, app, alice, alice.id))
		secret := b.keys.secret
		b.keys.loses(newSAMLSecret())
		post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Empty(t, post)
		b.keys.loses(secret)
		_, err = b.SAMLAnswer(b.ctx, code, samlBrowser)
		require.NoError(t, err)
	})

	t.Run("a store that fails gives no answer", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		app, _ := b.own(t, samlApp())
		alice := b.person(t, "alice@acme.example")
		code := b.decided(t, b.enters(t, app, alice, alice.id))
		askingLoses(t, cut, func() error {
			post, err := b.SAMLAnswer(b.ctx, code, samlBrowser)
			assert.Equal(t, err == nil, post != Post{})
			return err
		})
	})
}

func TestSAMLAttributes(t *testing.T) {
	t.Parallel()
	one := func(name string, values ...string) samlapp.Attribute {
		return samlapp.Attribute{Name: name, Values: values}
	}
	for name, c := range map[string]struct {
		who  known
		role string
		want []samlapp.Attribute
	}{
		"all": {
			known{Account: identity.User{Name: "Alice"}, Address: "alice@acme.example", Groups: []string{"Makers", "Readers"}},
			"Editor",
			[]samlapp.Attribute{one("name", "Alice"), one("email", "alice@acme.example"), one("app_role", "Editor"), one("groups", "Makers", "Readers")},
		},
		"no address": {
			known{Account: identity.User{Name: "Alice"}, Groups: []string{"Makers"}},
			"Editor",
			[]samlapp.Attribute{one("name", "Alice"), one("app_role", "Editor"), one("groups", "Makers")},
		},
		"no role, and no groups": {
			known{Account: identity.User{Name: "Alice"}, Address: "alice@acme.example", Groups: []string{}},
			"",
			[]samlapp.Attribute{one("name", "Alice"), one("email", "alice@acme.example")},
		},
		"nothing": {known{}, "", nil},
	} {
		assert.Equal(t, c.want, samlAttributes(c.who, identity.AppSession{AppRole: c.role}), name)
	}

	t.Run("a company's app hears nothing of another company", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme, beta, alice := b.company(t, "Acme"), b.company(t, "Beta"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		b.joins(t, alice, beta, identity.RoleAdmin, "alice@beta.example")
		b.group(t, acme, "Makers", alice)
		b.group(t, beta, "Writers", alice)
		app, _ := b.ofCompany(t, acme, samlApp(samlByAddress))
		post, err := b.SAMLAnswer(b.ctx, b.decided(t, b.enters(t, app, alice, "alice@acme.example")), samlBrowser)
		require.NoError(t, err)
		in, err := samlTakes(t, b.libraryOf(t, app), post, "_one")
		require.NoError(t, err)
		assert.Equal(t, "alice@acme.example", in.Subject.NameID.Value)
		assert.Equal(t, map[string][]string{
			"name": {"alice"}, "email": {"alice@acme.example"}, "app_role": {"Viewer"}, "groups": {"Makers"},
		}, samlTold(in))
	})
}

func TestNameIDOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		knows, address, want, format string
	}{
		"by id":                     {NameIDAccount, "alice@acme.example", "alice", samlapp.FormatPersistent},
		"by id, without an address": {NameIDAccount, "", "alice", samlapp.FormatPersistent},
		"by address":                {NameIDAddress, "alice@acme.example", "alice@acme.example", samlapp.FormatEmail},
		"by address, without one":   {NameIDAddress, "", "", samlapp.FormatEmail},
	} {
		got, format, named := nameIDOf(SAMLSettings{NameID: c.knows}, "alice", c.address)
		assert.Equal(t, c.want, got, name)
		assert.Equal(t, c.format, format, name)
		assert.Equal(t, c.want != "", named, name)
	}
}

func TestSAMLSignOut(t *testing.T) {
	t.Parallel()
	signed := func(t *testing.T, doc string) samlapp.Sent {
		t.Helper()
		return samlInForm(samlSigned(t, samlWikis(), doc))
	}

	t.Run("signed, by an app of a company", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme, samlApp(samlSigning, samlByAddress))
		other, _ := b.ofCompany(t, acme, ownersNamed("Boards"))
		session, stays := b.enters(t, app, alice, "alice@acme.example"), b.inside(t, other, alice)
		wiki := samlWikis()
		said := samlSaid(t, session, "alice@acme.example")

		_, err := b.SAMLSignOut(b.ctx, samlInAddress(t, &wiki, said))
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppUnknown)
		_, err = b.SAMLSignOut(b.ctx, samlAt(app, samlInAddress(t, &wiki, said)))
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		b.stillInside(t, session, stays)

		post, err := b.SAMLSignOut(b.ctx, samlAt(app, samlInAddress(t, &wiki, samlTo(app, said))))
		require.NoError(t, err)
		b.putOut(t, EndedSignedOut, ownersEnds, session)
		b.stillInside(t, stays)
		require.NotNil(t, post)
		assert.Equal(t, ownersEnds, post.Action)
		assert.Equal(t, "SAMLResponse", post.Field)
		assert.Equal(t, samlPage, post.RelayState)
		require.NoError(t, samlOut(b.libraryOf(t, app), *post))
		answer := samlReads[saml.LogoutResponse](t, post.Value, b.certOf(t, acme))
		assert.Equal(t, "_out", answer.InResponseTo)
		require.NotNil(t, answer.Issuer)
		assert.Equal(t, samlUsFor(app), answer.Issuer.Value)
	})

	t.Run("a company's key that cannot be opened signs no answer", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme, samlApp(samlSigning))
		sent := samlAt(app, signed(t, samlTo(app, samlSaid(t, b.enters(t, app, alice, alice.id), alice.id))))
		b.d.Seals = service.NewProjectSecretVault(bytes.Repeat([]byte{9}, 32))
		post, err := b.SAMLSignOut(b.ctx, sent)
		ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
		assert.Nil(t, post)
	})

	t.Run("signed, by an app of the project", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t, samlApp(samlSigning))
		other, _ := b.own(t, ownersNamed("Boards"))
		session, with := b.enters(t, app, alice, alice.id), b.inside(t, other, alice)
		post, err := b.SAMLSignOut(b.ctx, signed(t, samlSaid(t, session, alice.id)))
		require.NoError(t, err)
		assert.NotNil(t, post)
		b.putOut(t, EndedSession, ownersEnds, session, with)
	})

	t.Run("a signature that is missing or wrong", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t, samlApp(samlSigning))
		session := b.enters(t, app, alice, alice.id)
		for _, doc := range []string{samlSaid(t, session, alice.id), samlSigned(t, samlOthers(), samlSaid(t, session, alice.id))} {
			post, err := b.SAMLSignOut(b.ctx, samlInForm(doc))
			ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppSecretWrong)
			assert.Nil(t, post)
		}
		b.stillInside(t, session)
		assert.Equal(t, []string{"secret", "secret"}, b.refusals(app))
	})

	t.Run("an app without a certificate signs nobody out", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t, samlApp())
		session := b.enters(t, app, alice, alice.id)
		for _, doc := range []string{samlSaid(t, session, alice.id), samlSigned(t, samlWikis(), samlSaid(t, session, alice.id))} {
			post, err := b.SAMLSignOut(b.ctx, samlInForm(doc))
			require.NoError(t, err)
			assert.Nil(t, post)
		}
		b.stillInside(t, session)
	})

	t.Run("what the app has no word over is answered alike, and ends nothing", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
		app, _ := b.own(t, samlApp(samlSigning))
		other, _ := b.own(t, ownersNamed("Boards"))
		alices, boards := b.enters(t, app, alice, alice.id), b.inside(t, other, alice)
		ended := b.enters(t, app, bob, bob.id)
		require.NoError(t, b.leaves(b.ctx, ended, &app))
		endedAt := b.opening(t, ended).EndedAtMs
		b.clock.Add(1000)

		for name, doc := range map[string]string{
			"another app's session": samlSaid(t, boards, alice.id),
			"another's name":        samlSaid(t, alices, bob.id),
			"no session of ours":    samlSaid(t, identity.AppSession{ID: "unknown"}, alice.id),
			"ended before":          samlSaid(t, ended, bob.id),
		} {
			post, err := b.SAMLSignOut(b.ctx, signed(t, doc))
			require.NoError(t, err, name)
			require.NotNil(t, post, name)
			assert.Equal(t, ownersEnds, post.Action, name)
		}
		b.stillInside(t, alices, boards)
		assert.Equal(t, endedAt, b.opening(t, ended).EndedAtMs)
	})

	t.Run("an app that has run out of time for it", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t, samlApp(samlSigning))
		session := b.enters(t, app, alice, alice.id)
		until := samlWith(t, samlSaid(t, session, alice.id), ` ID="_out"`, ` ID="_out" NotOnOrAfter="2027-01-15T08:00:30Z"`)
		b.clock.Store(ownersNow + 30_000 + samlapp.SkewMs)
		_, err := b.SAMLSignOut(b.ctx, signed(t, until))
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		b.stillInside(t, session)
		b.clock.Add(-1)
		_, err = b.SAMLSignOut(b.ctx, signed(t, until))
		require.NoError(t, err)
		assert.NotZero(t, b.opening(t, session).EndedAtMs)
	})

	t.Run("an app without an address to answer at", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		alice := b.person(t, "alice@example.com")
		app, _ := b.own(t, samlApp(samlSigning, samlByAddress), ownersUntold)
		session := b.enters(t, app, alice, "")
		post, err := b.SAMLSignOut(b.ctx, signed(t, samlSaid(t, session, "bob@example.com")))
		require.NoError(t, err)
		assert.Nil(t, post)
		b.stillInside(t, session)
		post, err = b.SAMLSignOut(b.ctx, signed(t, samlSaid(t, session, "alice@example.com")))
		require.NoError(t, err)
		assert.Nil(t, post, "the browser goes to the signed-out page")
		assert.NotZero(t, b.opening(t, session).EndedAtMs)
	})

	t.Run("off, and another message", func(t *testing.T) {
		t.Parallel()
		b := newSAMLBench(t)
		b.own(t, samlApp(samlSigning))
		_, err := b.SAMLSignOut(b.ctx, signed(t, samlAsking))
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		b.settings.provider.SAMLOn = false
		_, err = b.SAMLSignOut(b.ctx, signed(t, samlSaying))
		ownersRefused(t, err, connect.CodeNotFound, refusal.AppProviderOff)
	})

	t.Run("a store that fails answers nothing", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newSAMLBench(t, cut.Into)
		acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme, samlApp(samlSigning))
		session := b.enters(t, app, alice, alice.id)
		sent := samlAt(app, signed(t, samlTo(app, samlSaid(t, session, alice.id))))
		askingLoses(t, cut, func() error {
			post, err := b.SAMLSignOut(b.ctx, sent)
			assert.Equal(t, err == nil, post != nil)
			return err
		})
		b.putOut(t, EndedSignedOut, ownersEnds, session)
	})
}

func TestSAMLNameIn(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	alice := b.person(t, "alice@acme.example")
	app, _ := b.own(t, samlApp(samlByAddress))
	row := b.opening(t, b.enters(t, app, alice, "alice@before.example"))
	sender := &samlSender{Registered: &app, Settings: SAMLSettings{NameID: NameIDAddress}}
	named := func() string {
		t.Helper()
		name, err := b.samlNameIn(b.ctx, sender, row)
		require.NoError(t, err)
		return name
	}
	assert.Equal(t, "alice@before.example", named(), "what the app was given when they came in")
	row.Tell = nil
	assert.Equal(t, "alice@acme.example", named())
	row.UserID = "nobody"
	assert.Empty(t, named())
	b.people.fault = errSAML
	_, err := b.samlNameIn(b.ctx, sender, row)
	require.ErrorIs(t, err, errSAML)
}

func TestSAMLGone(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	acme, alice := b.company(t, "Acme"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	app, _ := b.ofCompany(t, acme, samlApp(samlByAddress))
	row := b.opening(t, b.enters(t, app, alice, "alice@acme.example"))
	says := func(t *testing.T, row store.AppSessionRow) saml.LogoutRequest {
		t.Helper()
		word, err := b.samlGone(b.ctx, row)
		require.NoError(t, err)
		assert.Equal(t, "SAMLRequest", word.Field)
		return samlReads[saml.LogoutRequest](t, word.Value, b.certOf(t, acme))
	}

	got := says(t, row)
	require.NotNil(t, got.Issuer)
	assert.Equal(t, samlUsFor(app), got.Issuer.Value)
	assert.Equal(t, ownersEnds, got.Destination)
	assert.Equal(t, ownersNow, got.IssueInstant.UnixMilli())
	require.NotNil(t, got.NameID)
	assert.Equal(t, "alice@acme.example", got.NameID.Value)
	assert.Equal(t, samlapp.FormatEmail, got.NameID.Format)

	again := says(t, row)
	assert.NotEqual(t, got.ID, again.ID, "each try is a word of its own")

	byID := row
	byID.Tell = &store.AppTelling{Kind: KindSAML, URL: ownersEnds, NameID: alice.id}
	assert.Equal(t, samlapp.FormatPersistent, says(t, byID).NameID.Format)

	require.NoError(t, b.RemoveTenantApp(b.ctx, acme, app.Client.ID))
	removed := says(t, row)
	assert.Equal(t, "alice@acme.example", removed.NameID.Value, "an app that was removed is told all the same")
	require.NotNil(t, removed.Issuer)
	assert.Equal(t, samlUsFor(app), removed.Issuer.Value, "by the issuer it knows")

	b.d.Seals = service.NewProjectSecretVault(nil)
	word, err := b.samlGone(b.ctx, row)
	ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
	assert.Empty(t, word)

	told, err := b.Tell(b.ctx)
	require.NoError(t, err)
	assert.Zero(t, told)
	waits := b.opening(t, row.AppSession)
	assert.Greater(t, waits.NextTellAtMs, ownersNow, "the app is told once there is a key")
	require.NotNil(t, waits.Tell)
	assert.Equal(t, "alice@acme.example", waits.Tell.NameID)
}

func TestSAMLRefusal(t *testing.T) {
	t.Parallel()
	b := newSAMLBench(t)
	post, err := b.samlRefusal(b.ctx, identity.App{}, samlACS2, "_one", samlPage, samlapp.StatusNoPassive)
	require.NoError(t, err)
	require.NotNil(t, post)
	assert.Equal(t, Post{Action: samlACS2, Field: "SAMLResponse", Value: post.Value, RelayState: samlPage}, *post)
	says := samlReads[saml.Response](t, post.Value, samlOurs().CertDER)
	assert.Equal(t, "_one", says.InResponseTo)
	assert.Equal(t, samlACS2, says.Destination)
	require.NotNil(t, says.Status.StatusCode.StatusCode)
	assert.Equal(t, samlapp.StatusNoPassive, says.Status.StatusCode.StatusCode.Value)
	assert.Nil(t, says.Assertion)

	b.keys.sealed = map[string]string{}
	post, err = b.samlRefusal(b.ctx, identity.App{}, samlACS2, "_one", samlPage, samlapp.StatusNoPassive)
	ownersRefused(t, err, connect.CodeUnavailable, refusal.SAMLKeyUnavailable)
	assert.Nil(t, post)
}
