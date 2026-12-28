package samlapp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/samlidp"
)

// library is an app that is built on an independent library and knows this service by what it publishes.
func library(t *testing.T, certs ...[]byte) *saml.ServiceProvider {
	t.Helper()
	document, err := Metadata(About{EntityID: testUs, SSOURL: testSSO, SLOURL: testSLO, CertsDER: certs})
	require.NoError(t, err)
	var us saml.EntityDescriptor
	require.NoError(t, xml.Unmarshal(document, &us))
	address := func(text string) url.URL {
		parsed, err := url.Parse(text)
		require.NoError(t, err)
		return *parsed
	}
	return &saml.ServiceProvider{
		Clock:    dsig.NewFakeClockAt(time.UnixMilli(testNow).UTC()),
		EntityID: testApp, Key: appKey().key.(*rsa.PrivateKey), Certificate: appKey().cert,
		AcsURL: address(testACS), SloURL: address(testGone), IDPMetadata: &us,
	}
}

// leaves hands an app the answer to its word that somebody signed out in it, as a browser does.
func leaves(app *saml.ServiceProvider, answer []byte) error {
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(answer)}}
	r := httptest.NewRequest(http.MethodPost, testGone, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := app.ParseLogoutResponse(r, []string{"_out"})
	return err
}

// takes hands an answer to an app, as a browser does.
func takes(t *testing.T, app *saml.ServiceProvider, answer []byte, requestID string) (*saml.Assertion, error) {
	t.Helper()
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(answer)}}
	r := httptest.NewRequest(http.MethodPost, testACS, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, r.ParseForm())
	return app.ParseResponse(r, []string{requestID})
}

func testEntry(change ...func(*Entry)) Entry {
	e := Entry{
		EntityID: testUs, Audience: testApp, ACSURL: testACS, InResponseTo: "_one",
		NameID: "alice@acme.example", Format: FormatEmail, SessionIndex: "session-1",
		Attributes: []Attribute{{Name: "name", Values: []string{"Alice"}}, {Name: "groups", Values: []string{"Makers", "Readers"}}},
		SignedInMs: testNow - 60_000, NowMs: testNow, EndsAtMs: testNow + 3_600_000,
	}
	for _, c := range change {
		c(&e)
	}
	return e
}

// told returns what the attributes of an assertion say.
func told(a *saml.Assertion) map[string][]string {
	said := map[string][]string{}
	for _, statement := range a.AttributeStatements {
		for _, attribute := range statement.Attributes {
			for _, value := range attribute.Values {
				said[attribute.Name] = append(said[attribute.Name], value.Value)
			}
		}
	}
	return said
}

func at(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func TestAnswer(t *testing.T) {
	t.Parallel()
	pair := ourPair()
	app := library(t, pair.CertDER)

	t.Run("an app's library takes it", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(), pair)
		require.NoError(t, err)
		got, err := takes(t, app, answer, "_one")
		require.NoError(t, err)

		assert.Equal(t, testUs, got.Issuer.Value)
		assert.Equal(t, "alice@acme.example", got.Subject.NameID.Value)
		assert.Equal(t, FormatEmail, got.Subject.NameID.Format)
		assert.Equal(t, map[string][]string{"name": {"Alice"}, "groups": {"Makers", "Readers"}}, told(got))

		require.Len(t, got.Subject.SubjectConfirmations, 1)
		assert.Equal(t, confirmedByBearer, got.Subject.SubjectConfirmations[0].Method)
		confirmed := got.Subject.SubjectConfirmations[0].SubjectConfirmationData
		assert.Equal(t, testACS, confirmed.Recipient)
		assert.Equal(t, "_one", confirmed.InResponseTo)
		assert.WithinDuration(t, at(testNow+entryLastsMs), confirmed.NotOnOrAfter, 0)

		assert.WithinDuration(t, at(testNow), got.IssueInstant, 0)
		assert.WithinDuration(t, at(testNow-SkewMs), got.Conditions.NotBefore, 0)
		assert.WithinDuration(t, at(testNow+entryLastsMs), got.Conditions.NotOnOrAfter, 0)
		require.Len(t, got.Conditions.AudienceRestrictions, 1)
		assert.Equal(t, testApp, got.Conditions.AudienceRestrictions[0].Audience.Value)

		require.Len(t, got.AuthnStatements, 1)
		in := got.AuthnStatements[0]
		assert.Equal(t, "session-1", in.SessionIndex)
		assert.WithinDuration(t, at(testNow-60_000), in.AuthnInstant, 0)
		require.NotNil(t, in.SessionNotOnOrAfter)
		assert.WithinDuration(t, at(testNow+3_600_000), *in.SessionNotOnOrAfter, 0)
		require.NotNil(t, in.AuthnContext.AuthnContextClassRef)
		assert.Equal(t, classOneStep, in.AuthnContext.AuthnContextClassRef.Value)
	})

	t.Run("two steps", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(func(e *Entry) { e.TwoSteps = true }), pair)
		require.NoError(t, err)
		got, err := takes(t, app, answer, "_one")
		require.NoError(t, err)
		assert.Equal(t, classTwoSteps, got.AuthnStatements[0].AuthnContext.AuthnContextClassRef.Value)
	})

	t.Run("what somebody typed is no tag", func(t *testing.T) {
		t.Parallel()
		typed := "Alice </saml:AttributeValue><saml:AttributeValue>& Co.\n\t\"Admin\" 'x'"
		answer, err := Answer(testEntry(func(e *Entry) {
			e.NameID, e.Attributes = typed, []Attribute{{Name: "name", Values: []string{typed}}}
		}), pair)
		require.NoError(t, err)
		got, err := takes(t, app, answer, "_one")
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"name": {typed}}, told(got))
		assert.Equal(t, typed, got.Subject.NameID.Value)
	})

	t.Run("nothing to tell", func(t *testing.T) {
		t.Parallel()
		for name, attributes := range map[string][]Attribute{
			"none": nil, "one without a value": {{Name: "groups"}},
		} {
			answer, err := Answer(testEntry(func(e *Entry) { e.Attributes = attributes }), pair)
			require.NoError(t, err, name)
			got, err := takes(t, app, answer, "_one")
			require.NoError(t, err, name)
			assert.Empty(t, got.AttributeStatements, name)
		}
	})

	t.Run("one letter changed after it was signed", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(), pair)
		require.NoError(t, err)
		for _, change := range []struct{ old, now string }{{"Alice", "Alicf"}, {"session-1", "session-2"}, {testACS + `"`, testACS + `s"`}} {
			_, err = takes(t, app, []byte(with(t, string(answer), change.old, change.now)), "_one")
			require.Error(t, err, change.old)
		}
	})

	t.Run("by a key that is not published", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(), otherPair())
		require.NoError(t, err)
		_, err = takes(t, app, answer, "_one")
		require.Error(t, err)
	})

	t.Run("for the request it answers and no other", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(), pair)
		require.NoError(t, err)
		_, err = takes(t, app, answer, "_two")
		require.Error(t, err)
	})

	t.Run("each part has an id of its own and is signed", func(t *testing.T) {
		t.Parallel()
		one, err := Answer(testEntry(), pair)
		require.NoError(t, err)
		two, err := Answer(testEntry(), pair)
		require.NoError(t, err)
		ids := map[string]bool{}
		for _, answer := range [][]byte{one, two} {
			response := topOf(t, answer)
			assertion := childOf(t, response, "Assertion")
			for _, element := range []*etree.Element{response, assertion} {
				id := attributeOf(element, "ID")
				assert.True(t, goodID(id))
				ids[id] = true
				assert.Equal(t, "#"+id, referenceOf(t, element))
			}
		}
		assert.Len(t, ids, 4)
	})

	t.Run("a key that cannot be read", func(t *testing.T) {
		t.Parallel()
		answer, err := Answer(testEntry(), samlidp.KeyPair{KeyDER: []byte("no key"), CertDER: pair.CertDER})
		require.Error(t, err)
		assert.Empty(t, answer)
	})
}

// childOf returns the one child of an element with this name.
func childOf(t *testing.T, element *etree.Element, tag string) *etree.Element {
	t.Helper()
	var found []*etree.Element
	for _, child := range element.ChildElements() {
		if child.Tag == tag {
			found = append(found, child)
		}
	}
	require.Len(t, found, 1, tag)
	return found[0]
}

// referenceOf returns what the signature of an element says it covers.
func referenceOf(t *testing.T, element *etree.Element) string {
	t.Helper()
	info := childOf(t, childOf(t, element, "Signature"), "SignedInfo")
	return attributeOf(childOf(t, info, "Reference"), "URI")
}

// checked reads a message of ours as whoever knows only our certificate does, and returns what its signature covers.
func checked(t *testing.T, doc []byte, pair samlidp.KeyPair) []byte {
	t.Helper()
	cert, err := x509.ParseCertificate(pair.CertDER)
	require.NoError(t, err)
	covered, err := Verify(Sent{}, doc, cert)
	require.NoError(t, err)
	return covered
}

func TestRefusal(t *testing.T) {
	t.Parallel()
	pair := ourPair()
	answer, err := Refusal(testUs, testACS, "_one", StatusNoPassive, testNow, pair)
	require.NoError(t, err)

	var got saml.Response
	require.NoError(t, xml.Unmarshal(checked(t, answer, pair), &got))
	assert.Equal(t, "_one", got.InResponseTo)
	assert.Equal(t, testACS, got.Destination)
	assert.Equal(t, statusResponder, got.Status.StatusCode.Value)
	require.NotNil(t, got.Status.StatusCode.StatusCode)
	assert.Equal(t, StatusNoPassive, got.Status.StatusCode.StatusCode.Value)
	assert.WithinDuration(t, at(testNow), got.IssueInstant, 0)
	assert.NotContains(t, string(answer), "Assertion>", "nobody is let in by it")

	_, err = takes(t, library(t, pair.CertDER), answer, "_one")
	require.Error(t, err)

	_, err = Refusal(testUs, testACS, "_one", StatusNoPassive, testNow, samlidp.KeyPair{})
	require.Error(t, err)
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	pair := ourPair()
	word, err := SignOut(Gone{
		EntityID: testUs, Destination: testGone, NameID: "alice@acme.example", Format: FormatEmail, SessionIndex: "session-1", NowMs: testNow,
	}, pair)
	require.NoError(t, err)
	covered := checked(t, word, pair)

	var got saml.LogoutRequest
	require.NoError(t, xml.Unmarshal(covered, &got))
	require.NotNil(t, got.Issuer)
	assert.Equal(t, testUs, got.Issuer.Value)
	assert.Equal(t, testGone, got.Destination)
	require.NotNil(t, got.NameID)
	assert.Equal(t, "alice@acme.example", got.NameID.Value)
	assert.Equal(t, FormatEmail, got.NameID.Format)
	assert.WithinDuration(t, at(testNow), got.IssueInstant, 0)

	back, err := ReadLeaving(covered)
	require.NoError(t, err)
	assert.Equal(t, Leaving{
		ID: got.ID, EntityID: testUs, Destination: testGone, IssuedAtMs: testNow, EndsAtMs: testNow + goneLastsMs,
		NameID: "alice@acme.example", SessionIndex: "session-1",
	}, back)

	_, err = SignOut(Gone{}, samlidp.KeyPair{})
	require.Error(t, err)
}

func TestSignedOut(t *testing.T) {
	t.Parallel()
	pair := ourPair()
	answer, err := SignedOut(testUs, testGone, "_out", testNow, pair)
	require.NoError(t, err)

	app := library(t, pair.CertDER)
	require.NoError(t, leaves(app, answer))
	var got saml.LogoutResponse
	require.NoError(t, xml.Unmarshal(checked(t, answer, pair), &got))
	assert.Equal(t, "_out", got.InResponseTo)

	changed := with(t, string(answer), "_out", "_ouu")
	require.Error(t, leaves(app, []byte(changed)))

	_, err = SignedOut(testUs, testGone, "_out", testNow, samlidp.KeyPair{})
	require.Error(t, err)
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	now, before := ourPair().CertDER, otherPair().CertDER

	for name, certs := range map[string][][]byte{"one certificate": {now}, "two, the new one first": {now, before}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			us := library(t, certs...).IDPMetadata
			assert.Equal(t, testUs, us.EntityID)
			require.Len(t, us.IDPSSODescriptors, 1)
			provider := us.IDPSSODescriptors[0]
			require.NotNil(t, provider.WantAuthnRequestsSigned)
			assert.False(t, *provider.WantAuthnRequestsSigned)

			var published [][]byte
			for _, key := range provider.KeyDescriptors {
				assert.Equal(t, "signing", key.Use)
				require.Len(t, key.KeyInfo.X509Data.X509Certificates, 1)
				der, err := base64.StdEncoding.DecodeString(key.KeyInfo.X509Data.X509Certificates[0].Data)
				require.NoError(t, err)
				published = append(published, der)
			}
			assert.Equal(t, certs, published)

			assert.Equal(t, map[string]string{bindingRedirect: testSSO, bindingPost: testSSO}, places(provider.SingleSignOnServices))
			assert.Equal(t, map[string]string{bindingRedirect: testSLO, bindingPost: testSLO}, places(provider.SingleLogoutServices))
			assert.Equal(t, []saml.NameIDFormat{FormatPersistent, FormatEmail}, provider.NameIDFormats)
		})
	}

	t.Run("in the order the standard wants", func(t *testing.T) {
		t.Parallel()
		document, err := Metadata(About{EntityID: testUs, SSOURL: testSSO, SLOURL: testSLO, CertsDER: [][]byte{now, before}})
		require.NoError(t, err)
		var tags []string
		for _, element := range childOf(t, topOf(t, document), "IDPSSODescriptor").ChildElements() {
			tags = append(tags, element.Tag)
		}
		assert.Equal(t, []string{
			"KeyDescriptor", "KeyDescriptor", "SingleLogoutService", "SingleLogoutService", "NameIDFormat", "NameIDFormat",
			"SingleSignOnService", "SingleSignOnService",
		}, tags)
	})
}

// places returns where each way of bringing a message leads.
func places(endpoints []saml.Endpoint) map[string]string {
	at := make(map[string]string, len(endpoints))
	for _, e := range endpoints {
		at[e.Binding] = e.Location
	}
	return at
}

func TestSign(t *testing.T) {
	t.Parallel()
	pair := ourPair()
	element := func() *etree.Element { return newMessage("LogoutRequest", testUs, testGone, testNow) }

	t.Run("after the issuer, for the element's own id", func(t *testing.T) {
		t.Parallel()
		unsigned := element()
		addName(unsigned, "alice@acme.example", FormatEmail)
		got, err := sign(unsigned, pair)
		require.NoError(t, err)
		var tags []string
		for _, child := range got.ChildElements() {
			tags = append(tags, child.Tag)
		}
		assert.Equal(t, []string{"Issuer", "Signature", "NameID"}, tags)
		assert.Equal(t, "#"+attributeOf(got, "ID"), referenceOf(t, got))

		signature := childOf(t, got, "Signature")
		info := childOf(t, signature, "SignedInfo")
		assert.Equal(t, rsaSHA256, attributeOf(childOf(t, info, "SignatureMethod"), "Algorithm"))
		assert.Equal(t, transformExclusive, attributeOf(childOf(t, info, "CanonicalizationMethod"), "Algorithm"))
		assert.Equal(t, digestMethods[0], attributeOf(childOf(t, childOf(t, info, "Reference"), "DigestMethod"), "Algorithm"))
		brought := childOf(t, childOf(t, childOf(t, signature, "KeyInfo"), "X509Data"), "X509Certificate").Text()
		assert.Equal(t, base64.StdEncoding.EncodeToString(pair.CertDER), brought)

		_, err = sign(got, pair)
		require.Error(t, err, "it is signed already")
	})

	curve, err := x509.MarshalPKCS8PrivateKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	require.NoError(t, err)
	for name, key := range map[string][]byte{"a key that does not parse": []byte("no key"), "a key on a curve": curve, "no key": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := sign(element(), samlidp.KeyPair{KeyDER: key, CertDER: pair.CertDER})
			require.Error(t, err)
			assert.Nil(t, got)
		})
	}

	for name, change := range map[string]func(*etree.Element){
		"an element without an id":     func(e *etree.Element) { e.RemoveAttr("ID") },
		"an element without an issuer": func(e *etree.Element) { e.RemoveChild(e.ChildElements()[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			broken := element()
			change(broken)
			_, err := sign(broken, pair)
			require.Error(t, err)
		})
	}
}
