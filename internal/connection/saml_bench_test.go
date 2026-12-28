package connection

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

// The one sign-in that the tests of SAML are about: Acme's provider answers a request of Acme's.
const (
	samlNow        = provingNow
	samlYearMs     = 365 * dayMs
	samlProviderID = "https://signin.acme.example/saml"
	samlEntityID   = provingOrigin + "/company/acme"
	samlReturn     = samlEntityID + "/return"
	samlRequestID  = "_request-1"
	samlResponseID = "_response-1"
	samlAssertedID = "_assertion-1"
	samlPassword   = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	samlSHA256     = "http://www.w3.org/2001/04/xmlenc#sha256"
	samlSHA1       = "http://www.w3.org/2000/09/xmldsig#sha1"
)

// samlAlice is what a right answer says.
var samlAlice = said{
	Issuer: samlProviderID, Subject: "subject-of-alice", Address: "alice@acme.example",
	Profile: identity.Profile{Name: "Alice Example", GivenName: "Alice", FamilyName: "Example"},
}

// samlKey is a key somebody signs with, and the certificate that goes with it.
type samlKey struct {
	signer      crypto.Signer
	certificate *x509.Certificate
}

// samlRSAKeys are made once for all tests, as making one takes a while.
var samlRSAKeys = sync.OnceValues(func() (keys [2]*rsa.PrivateKey, err error) {
	for i := range keys {
		if keys[i], err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return keys, err
		}
	}
	return keys, nil
})

// samlTheirs is the key of Acme's provider, with a certificate that began a year ago and has a year left.
func samlTheirs(t *testing.T) samlKey {
	t.Helper()
	keys, err := samlRSAKeys()
	require.NoError(t, err)
	return samlCertified(t, keys[0], samlNow-samlYearMs, samlNow+samlYearMs)
}

// samlOther is another key, in a certificate that says the same as that of samlTheirs.
func samlOther(t *testing.T) samlKey {
	t.Helper()
	keys, err := samlRSAKeys()
	require.NoError(t, err)
	return samlCertified(t, keys[1], samlNow-samlYearMs, samlNow+samlYearMs)
}

// samlOnCurve is a key of the other kind.
func samlOnCurve(t *testing.T, curve elliptic.Curve) samlKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return samlCertified(t, key, samlNow-samlYearMs, samlNow+samlYearMs)
}

// samlCertified gives a key a certificate that holds from one moment to another.
func samlCertified(t *testing.T, signer crypto.Signer, beginsMs, endsMs int64) samlKey {
	t.Helper()
	about := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signin.acme.example"},
		NotBefore: time.UnixMilli(beginsMs), NotAfter: time.UnixMilli(endsMs),
	}
	der, err := x509.CreateCertificate(rand.Reader, about, about, signer.Public(), signer)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return samlKey{signer: signer, certificate: certificate}
}

// pair is the key and its certificate as a provider of pkg/samlidp takes them.
func (k samlKey) pair(t *testing.T) samlidp.KeyPair {
	t.Helper()
	key, err := x509.MarshalPKCS8PrivateKey(k.signer)
	require.NoError(t, err)
	return samlidp.KeyPair{KeyDER: key, CertDER: k.certificate.Raw}
}

// samlProviderOf is Acme's provider, which signs with these keys.
func samlProviderOf(keys ...samlKey) samlProvider {
	p := samlProvider{EntityID: samlProviderID, PageURL: "https://signin.acme.example/saml/sso"}
	for _, key := range keys {
		p.Certificates = append(p.Certificates, key.certificate)
	}
	return p
}

// samlMetadata is what Acme's provider publishes of itself.
func samlMetadata(keys ...samlKey) string {
	pairs := make([]samlidp.KeyPair, 0, len(keys))
	for _, key := range keys {
		pairs = append(pairs, samlidp.KeyPair{CertDER: key.certificate.Raw})
	}
	return provingMetadata(samlProviderID, pairs...)
}

// samlWanted is what the right answer is asked for.
func samlWanted(change ...func(*samlWant)) samlWant {
	want := samlWant{
		RequestID: samlRequestID, Provider: samlProviderID, EntityID: samlEntityID, ReturnTo: samlReturn, NowMs: samlNow,
	}
	for _, do := range change {
		do(&want)
	}
	return want
}

// samlService is a service that reads answers and nothing else, and what it logs.
func samlService() (*Service, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.InfoLevel)
	s := New(Deps{Origins: provingOrigins{}, Log: zap.New(core)})
	s.now = func() int64 { return samlNow }
	return s, logs
}

// samlConnection is a draft of Acme's to a provider that signs with these keys.
func samlConnection(keys ...samlKey) opened {
	return opened{
		SignInConnection: identity.SignInConnection{
			ID: "connection-1", TenantID: "acme", Protocol: ProtocolSAML, State: StateDraft, Version: 1,
		},
		settings: Settings{SAML: &SAMLSettings{MetadataXML: samlMetadata(keys...)}},
	}
}

// samlAttribute is one attribute of a person.
type samlAttribute struct {
	name   string
	values []string
}

// samlSays is what a provider's answer says. Each text goes into the XML as it stands, so a comment can stand in one.
// What is empty is left out.
type samlSays struct {
	ResponseID, AssertionID           string
	Issuer, Destination, InResponseTo string
	Status, SubStatus                 string
	NoAssertion                       bool
	NameID, NameIDFormat              string
	Method, Recipient, ConfirmsTo     string
	Audiences                         [][]string
	ContextClass                      string
	Attributes                        []samlAttribute

	IssuedMs, BeginsMs, EndsMs               int64
	ConfirmationBeginsMs, ConfirmationEndsMs int64
}

// samlRight is the right answer, with these changes to it.
func samlRight(change ...func(*samlSays)) samlSays {
	says := samlSays{
		ResponseID: samlResponseID, AssertionID: samlAssertedID,
		Issuer: samlProviderID, Destination: samlReturn, InResponseTo: samlRequestID, Status: saml.StatusSuccess,
		NameID: samlAlice.Subject, NameIDFormat: string(saml.PersistentNameIDFormat),
		Method: bearer, Recipient: samlReturn, ConfirmsTo: samlRequestID,
		Audiences: [][]string{{samlEntityID}}, ContextClass: samlPassword,
		Attributes: []samlAttribute{
			{"email", []string{samlAlice.Address}},
			{"displayName", []string{samlAlice.Profile.Name}},
			{"firstName", []string{samlAlice.Profile.GivenName}},
			{"lastName", []string{samlAlice.Profile.FamilyName}},
		},
		IssuedMs: samlNow, BeginsMs: samlNow - 1000, EndsMs: samlNow + 300_000, ConfirmationEndsMs: samlNow + 300_000,
	}
	for _, do := range change {
		do(&says)
	}
	return says
}

// samlNaming makes an answer name another address.
func samlNaming(address string) func(*samlSays) {
	return func(says *samlSays) { says.Attributes[0].values = []string{address} }
}

// samlAsserted is what the right answer says once it is verified, with these changes to it.
func samlAsserted(change ...func(*assertion)) assertion {
	a := assertion{
		Destination: samlReturn, InResponseTo: samlRequestID, Issuer: samlProviderID,
		NameID: samlAlice.Subject, NameIDFormat: string(saml.PersistentNameIDFormat),
		NotBeforeMs: samlNow - 1000, EndsAtMs: samlNow + 300_000, Audiences: [][]string{{samlEntityID}},
		Confirmations: []confirmation{{
			Method: bearer, Recipient: samlReturn, InResponseTo: samlRequestID, EndsAtMs: samlNow + 300_000,
		}},
		ContextClass: samlPassword,
		Attributes: map[string][]string{
			"email": {samlAlice.Address}, "displayname": {samlAlice.Profile.Name},
			"firstname": {samlAlice.Profile.GivenName}, "lastname": {samlAlice.Profile.FamilyName},
		},
	}
	for _, do := range change {
		do(&a)
	}
	return a
}

// samlTag is one element with its attributes and what is inside it.
func samlTag(name, attributes string, inside ...string) string {
	return "<" + name + attributes + ">" + strings.Join(inside, "") + "</" + name + ">"
}

// samlAttr is one attribute, and nothing where its value is empty.
func samlAttr(name, value string) string {
	if value == "" {
		return ""
	}
	return " " + name + `="` + value + `"`
}

// samlTime is a moment as SAML writes it, and nothing where there is none.
func samlTime(ms int64) string {
	if ms == 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

// xml is the answer, not signed.
func (a samlSays) xml() string {
	second := ""
	if a.SubStatus != "" {
		second = samlTag("samlp:StatusCode", samlAttr("Value", a.SubStatus))
	}
	inside := []string{
		samlTag("saml:Issuer", "", a.Issuer),
		samlTag("samlp:Status", "", samlTag("samlp:StatusCode", samlAttr("Value", a.Status), second)),
	}
	if !a.NoAssertion {
		inside = append(inside, a.assertion())
	}
	return samlTag("samlp:Response", samlAttr("xmlns:samlp", protocolSpace)+samlAttr("xmlns:saml", assertionSpace)+
		samlAttr("ID", a.ResponseID)+samlAttr("Version", "2.0")+samlAttr("IssueInstant", samlTime(a.IssuedMs))+
		samlAttr("Destination", a.Destination)+samlAttr("InResponseTo", a.InResponseTo), inside...)
}

func (a samlSays) assertion() string {
	var audiences, attributes strings.Builder
	for _, allowed := range a.Audiences {
		names := make([]string, 0, len(allowed))
		for _, name := range allowed {
			names = append(names, samlTag("saml:Audience", "", name))
		}
		audiences.WriteString(samlTag("saml:AudienceRestriction", "", names...))
	}
	for _, attribute := range a.Attributes {
		values := make([]string, 0, len(attribute.values))
		for _, value := range attribute.values {
			values = append(values, samlTag("saml:AttributeValue", "", value))
		}
		attributes.WriteString(samlTag("saml:Attribute", samlAttr("Name", attribute.name), values...))
	}
	return samlTag("saml:Assertion", samlAttr("xmlns:saml", assertionSpace)+samlAttr("ID", a.AssertionID)+
		samlAttr("Version", "2.0")+samlAttr("IssueInstant", samlTime(a.IssuedMs)),
		samlTag("saml:Issuer", "", a.Issuer),
		samlTag("saml:Subject", "",
			samlTag("saml:NameID", samlAttr("Format", a.NameIDFormat), a.NameID),
			samlTag("saml:SubjectConfirmation", samlAttr("Method", a.Method), samlTag("saml:SubjectConfirmationData",
				samlAttr("InResponseTo", a.ConfirmsTo)+samlAttr("Recipient", a.Recipient)+
					samlAttr("NotBefore", samlTime(a.ConfirmationBeginsMs))+samlAttr("NotOnOrAfter", samlTime(a.ConfirmationEndsMs))))),
		samlTag("saml:Conditions", samlAttr("NotBefore", samlTime(a.BeginsMs))+samlAttr("NotOnOrAfter", samlTime(a.EndsMs)),
			audiences.String()),
		samlTag("saml:AuthnStatement", samlAttr("AuthnInstant", samlTime(a.IssuedMs)),
			samlTag("saml:AuthnContext", "", samlTag("saml:AuthnContextClassRef", "", a.ContextClass))),
		samlTag("saml:AttributeStatement", "", attributes.String()))
}

// samlRead reads XML that a test wrote, and returns its root.
func samlRead(t *testing.T, doc string) *etree.Element {
	t.Helper()
	root, err := rootOf([]byte(doc))
	require.NoError(t, err)
	return root
}

// samlWritten writes a document. Every element has an end tag of its own, so that a test knows which text to change, and
// the end of a line that was written as a character stays one.
func samlWritten(t *testing.T, root *etree.Element) string {
	t.Helper()
	tree := etree.NewDocumentWithRoot(root)
	tree.WriteSettings = etree.WriteSettings{CanonicalEndTags: true, CanonicalText: true}
	doc, err := tree.WriteToString()
	require.NoError(t, err)
	return doc
}

// samlFound is the element of a document with an id.
func samlFound(t *testing.T, root *etree.Element, id string) *etree.Element {
	t.Helper()
	for _, el := range elementsOf(root) {
		if attributeOf(el, "ID") == id {
			return el
		}
	}
	require.FailNow(t, "no element has the id "+id)
	return nil
}

// samlSwapped is a document with the first of a text in it changed.
func samlSwapped(t *testing.T, doc, old, now string) string {
	t.Helper()
	require.Contains(t, doc, old)
	return strings.Replace(doc, old, now, 1)
}

// samlForm is how one signature is made and written.
type samlForm struct {
	signs    string              // how it is signed
	digests  string              // how the digest is made that is signed
	prefixes string              // the prefixes that are kept although nothing seems to use them
	named    []*x509.Certificate // the certificates it names
	brokenBy string              // what stands after each 76 characters of base64
	plain    bool                // it is written without a prefix
}

// samlHashes are the hashes of the methods to sign and to digest with.
var samlHashes = map[string]crypto.Hash{
	dsig.RSASHA1SignatureMethod:     crypto.SHA1,
	dsig.RSASHA256SignatureMethod:   crypto.SHA256,
	dsig.RSASHA384SignatureMethod:   crypto.SHA384,
	dsig.RSASHA512SignatureMethod:   crypto.SHA512,
	dsig.ECDSASHA256SignatureMethod: crypto.SHA256,
	dsig.ECDSASHA384SignatureMethod: crypto.SHA384,
	dsig.ECDSASHA512SignatureMethod: crypto.SHA512,

	samlSHA1:   crypto.SHA1,
	samlSHA256: crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
}

// samlSigned signs the element with an id as a provider does, and puts the signature after its issuer. The element
// itself declares every prefix used in it.
func samlSigned(t *testing.T, doc, id string, by samlKey, change ...func(*samlForm)) string {
	t.Helper()
	form := samlForm{
		signs: dsig.RSASHA256SignatureMethod, digests: samlSHA256, named: []*x509.Certificate{by.certificate},
	}
	if _, isECDSA := by.signer.(*ecdsa.PrivateKey); isECDSA {
		form.signs = dsig.ECDSASHA256SignatureMethod
	}
	for _, do := range change {
		do(&form)
	}

	root := samlRead(t, doc)
	over := samlFound(t, root, id)
	canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(form.prefixes).Canonicalize(over.Copy())
	require.NoError(t, err)
	info := form.written(form.info(id, base64.StdEncoding.EncodeToString(samlDigest(t, form.digests, canonical))))
	signature := form.written(samlTag("ds:Signature", samlAttr("xmlns:ds", dsig.Namespace),
		info, samlTag("ds:SignatureValue", "", form.text(by.signs(t, form.signs, info))), form.keys()))

	issuer := childOf(over, assertionSpace, "Issuer")
	require.NotNil(t, issuer)
	over.InsertChildAt(issuer.Index()+1, samlRead(t, signature))
	return samlWritten(t, root)
}

// info is what a signature signs. It is written in canonical form, so its bytes are the ones a reader checks.
func (f samlForm) info(id, digest string) string {
	kept := ""
	if f.prefixes != "" {
		kept = samlTag("ec:InclusiveNamespaces", samlAttr("xmlns:ec", canonicalForm)+samlAttr("PrefixList", f.prefixes))
	}
	return samlTag("ds:SignedInfo", samlAttr("xmlns:ds", dsig.Namespace),
		samlTag("ds:CanonicalizationMethod", samlAttr("Algorithm", canonicalForm)),
		samlTag("ds:SignatureMethod", samlAttr("Algorithm", f.signs)),
		samlTag("ds:Reference", samlAttr("URI", "#"+id),
			samlTag("ds:Transforms", "",
				samlTag("ds:Transform", samlAttr("Algorithm", string(dsig.EnvelopedSignatureAltorithmId))),
				samlTag("ds:Transform", samlAttr("Algorithm", canonicalForm), kept)),
			samlTag("ds:DigestMethod", samlAttr("Algorithm", f.digests)),
			samlTag("ds:DigestValue", "", digest)))
}

// samlWithoutPrefix takes the prefix out of a signature, whose elements then stand in the namespace around them.
var samlWithoutPrefix = strings.NewReplacer("xmlns:ds=", "xmlns=", "<ds:", "<", "</ds:", "</")

// written is a part of a signature as the form writes it.
func (f samlForm) written(part string) string {
	if f.plain {
		return samlWithoutPrefix.Replace(part)
	}
	return part
}

// keys names the certificates, where there are any to name.
func (f samlForm) keys() string {
	if len(f.named) == 0 {
		return ""
	}
	var certificates strings.Builder
	for _, certificate := range f.named {
		certificates.WriteString(samlTag("ds:X509Certificate", "", f.text(certificate.Raw)))
	}
	return samlTag("ds:KeyInfo", "", samlTag("ds:X509Data", "", certificates.String()))
}

// text is bytes as base64, broken into lines where the form is.
func (f samlForm) text(raw []byte) string {
	text := base64.StdEncoding.EncodeToString(raw)
	if f.brokenBy == "" {
		return text
	}
	return samlLines(text, 76, f.brokenBy)
}

// samlLines breaks a text into lines, each with its end.
func samlLines(text string, length int, end string) string {
	var lines strings.Builder
	for len(text) > length {
		lines.WriteString(text[:length] + end)
		text = text[length:]
	}
	return lines.String() + text + end
}

// samlDigest is the digest of bytes by one of the methods in samlHashes.
func samlDigest(t *testing.T, method string, text []byte) []byte {
	t.Helper()
	hash, known := samlHashes[method]
	require.True(t, known, method)
	digest := hash.New()
	digest.Write(text)
	return digest.Sum(nil)
}

// signs makes the value of a signature as the standard writes it: for ECDSA, its two numbers one after the other.
func (k samlKey) signs(t *testing.T, method, text string) []byte {
	t.Helper()
	digest := samlDigest(t, method, []byte(text))
	key, isECDSA := k.signer.(*ecdsa.PrivateKey)
	if !isECDSA {
		value, err := k.signer.Sign(rand.Reader, digest, samlHashes[method])
		require.NoError(t, err)
		return value
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	require.NoError(t, err)
	size := (key.Curve.Params().BitSize + 7) / 8
	value := make([]byte, 2*size)
	r.FillBytes(value[:size])
	s.FillBytes(value[size:])
	return value
}

// samlAnswer is the right answer with these changes, whose assertion the provider signed.
func samlAnswer(t *testing.T, by samlKey, change ...func(*samlSays)) string {
	t.Helper()
	says := samlRight(change...)
	return samlSigned(t, says.xml(), says.AssertionID, by)
}

// samlPosted is an answer as a browser carries it.
func samlPosted(doc string) string { return base64.StdEncoding.EncodeToString([]byte(doc)) }

// samlRefusedBy requires that an answer was refused by one check, and for one reason.
func samlRefusedBy(t *testing.T, err error, reason refusal.Reason, check string) {
	t.Helper()
	var failed *answerError
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, check, failed.check)
	code := connect.CodeUnauthenticated
	if reason == refusal.ConnectionDeclined || reason == refusal.ConnectionAddressUnusable {
		code = connect.CodePermissionDenied
	}
	provingRefused(t, err, code, reason)
}

// samlSignsIn answers the request in a page's address, as the provider does for somebody with this address, and returns
// what their browser posts.
func samlSignsIn(t *testing.T, by samlKey, page, address string, change ...func(*samlSays)) url.Values {
	t.Helper()
	request := (&provingSAML{entityID: samlProviderID, pair: by.pair(t)}).asks(t, page)
	says := samlRight(samlNaming(address), func(says *samlSays) {
		says.Destination, says.Recipient, says.Audiences = request.ACSURL, request.ACSURL, [][]string{{request.Issuer}}
		says.InResponseTo, says.ConfirmsTo = request.ID, request.ID
	})
	for _, do := range change {
		do(&says)
	}
	return url.Values{
		"SAMLResponse": {samlPosted(samlSigned(t, says.xml(), says.AssertionID, by))}, "RelayState": {request.RelayState},
	}
}

// samlForgedAddress is what the assertions say that nobody signed.
const samlForgedAddress = "mallory@acme.example"

// samlForged is a copy of an element that nobody signed. It has ids of its own and names somebody else.
func samlForged(signed *etree.Element) *etree.Element {
	forged := signed.Copy()
	if signature := childOf(forged, dsig.Namespace, dsig.SignatureTag); signature != nil {
		forged.RemoveChild(signature)
	}
	for _, el := range elementsOf(forged) {
		if id := attributeOf(el, "ID"); id != "" {
			el.CreateAttr("ID", id+"-forged")
		}
		if el.Text() == samlAlice.Address {
			el.SetText(samlForgedAddress)
		}
	}
	return forged
}

// samlWrapping is one way to show a reader an assertion that the signature beside it does not cover.
type samlWrapping struct {
	name string
	// signs is the id of the element the provider signed.
	signs string
	// check is the check of checkAnswerShape that refuses it.
	check string
	// wrap gets the right answer, its assertion, and the signature of the element that is signed. It returns the root
	// of the document that is sent.
	wrap func(answer, one, signature *etree.Element) *etree.Element
}

// samlWrappings are the eight that are known by number (Somorovsky and others, "On Breaking SAML", 2012), and those that
// move an id or a signature.
var samlWrappings = []samlWrapping{
	{
		name: "1: the signed answer inside its signature, in another answer", signs: samlResponseID, check: "assertion_place",
		wrap: func(answer, _, signature *etree.Element) *etree.Element {
			forged := samlForged(answer)
			answer.RemoveChild(signature)
			signature.AddChild(answer)
			forged.InsertChildAt(1, signature)
			return forged
		},
	},
	{
		name: "2: the signed answer beside its signature, in another answer", signs: samlResponseID, check: "assertion_place",
		wrap: func(answer, _, signature *etree.Element) *etree.Element {
			forged := samlForged(answer)
			answer.RemoveChild(signature)
			forged.InsertChildAt(1, signature)
			forged.InsertChildAt(1, answer)
			return forged
		},
	},
	{
		name: "3: another assertion before the signed one", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			answer.InsertChildAt(one.Index(), samlForged(one))
			return answer
		},
	},
	{
		name: "4: another assertion around the signed one", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			forged := samlForged(one)
			answer.AddChild(forged)
			forged.AddChild(one)
			return answer
		},
	},
	{
		name: "5: the signature in another assertion, before the signed one", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, signature *etree.Element) *etree.Element {
			forged := samlForged(one)
			forged.InsertChildAt(1, signature)
			answer.InsertChildAt(one.Index(), forged)
			return answer
		},
	},
	{
		name: "6: the signed assertion inside its signature, in another assertion", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, signature *etree.Element) *etree.Element {
			forged := samlForged(one)
			one.RemoveChild(signature)
			signature.AddChild(one)
			forged.InsertChildAt(1, signature)
			answer.AddChild(forged)
			return answer
		},
	},
	{
		name: "7: another assertion among the extensions", signs: samlAssertedID, check: "assertion_place",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			extensions := etree.NewElement("samlp:Extensions")
			extensions.AddChild(samlForged(one))
			answer.InsertChildAt(1, extensions)
			return answer
		},
	},
	{
		name: "8: the signed assertion in an object of its signature, in another assertion", signs: samlAssertedID,
		check: "two_assertions",
		wrap: func(answer, one, signature *etree.Element) *etree.Element {
			forged := samlForged(one)
			one.RemoveChild(signature)
			object := etree.NewElement("ds:Object")
			object.AddChild(one)
			signature.AddChild(object)
			forged.InsertChildAt(1, signature)
			answer.AddChild(forged)
			return answer
		},
	},
	{
		name: "another assertion after the signed one", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			answer.AddChild(samlForged(one))
			return answer
		},
	},
	{
		name: "another assertion inside the signed one", signs: samlAssertedID, check: "two_assertions",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			one.AddChild(samlForged(one))
			return answer
		},
	},
	{
		name: "another assertion inside a signed answer", signs: samlResponseID, check: "two_assertions",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			answer.InsertChildAt(one.Index(), samlForged(one))
			return answer
		},
	},
	{
		name: "an id that stands twice", signs: samlAssertedID, check: "id_twice",
		wrap: func(answer, one, _ *etree.Element) *etree.Element {
			forged := samlForged(one)
			forged.CreateAttr("ID", samlAssertedID)
			answer.InsertChildAt(one.Index(), forged)
			return answer
		},
	},
	{
		name: "the signature moved to an assertion it is not over", signs: samlAssertedID, check: "reference",
		wrap: func(answer, one, signature *etree.Element) *etree.Element {
			forged := samlForged(one)
			forged.InsertChildAt(1, signature)
			answer.RemoveChild(one)
			answer.AddChild(forged)
			return answer
		},
	},
}

// made is the document that is sent, made from a right answer.
func (w samlWrapping) made(t *testing.T, by samlKey) string {
	t.Helper()
	root := samlRead(t, samlSigned(t, samlRight().xml(), w.signs, by))
	signature := childOf(samlFound(t, root, w.signs), dsig.Namespace, dsig.SignatureTag)
	require.NotNil(t, signature)
	doc := samlWritten(t, w.wrap(root, samlFound(t, root, samlAssertedID), signature))
	require.Contains(t, doc, samlForgedAddress)
	return doc
}
