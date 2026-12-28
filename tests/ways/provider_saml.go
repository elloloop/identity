//go:build e2e || load

package ways

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// The paths of a company's SAML server: what it says of itself, and its page.
const (
	metadataPath = "/metadata"
	samlPagePath = "/sso"
)

// What the words of a SAML message are.
const (
	samlProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlOneStep   = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	samlTwoSteps  = "https://refeds.org/profile/mfa"
	samlSigning   = "http://www.w3.org/2000/09/xmldsig#"
)

const (
	// samlGoodFor is how long an answer may be brought, and how long before it was made it counts, for clocks that do
	// not agree.
	samlGoodFor = 5 * time.Minute
	// longestSAMLRequest is more than any request of the service's has.
	longestSAMLRequest = 64 << 10
)

// samlServer is a server that signs people in by SAML. It answers the requests of one service alone, and sends people
// back only to where that service takes answers.
type samlServer struct {
	*loginPage
	// takes are the service it answers and where that takes answers. It is asked at every request.
	takes func() (entityID, returnTo string)
	// keys are those it publishes. It signs with the first.
	keys []CertifiedKey
}

// CertifiedKey is a key a SAML server signs with, and the certificate it publishes the key in.
type CertifiedKey struct {
	key         *rsa.PrivateKey
	certificate []byte
}

// CertifiedKey makes a key for the server of this name, whose certificate ends at a moment of the World's clock. The
// zero time is no end: such a certificate outlives every journey.
func (w *World) CertifiedKey(name string, ends time.Time) CertifiedKey {
	w.T.Helper()
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		w.T.Fatalf("making a key for %s: %v", name, err)
	}
	template := certificateFor(name)
	if !ends.IsZero() {
		template.NotAfter = ends
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		w.T.Fatalf("making a certificate for %s that ends at %v: %v", name, ends, err)
	}
	return CertifiedKey{key: key, certificate: certificate}
}

// newSAMLServer is a server that nobody can reach until it opens.
func newSAMLServer(w *World, key CertifiedKey, takes func() (entityID, returnTo string)) *samlServer {
	return &samlServer{loginPage: newLoginPage(w), takes: takes, keys: []CertifiedKey{key}}
}

// calls are what the server answers.
func (l *samlServer) calls() http.Handler {
	calls := http.NewServeMux()
	calls.HandleFunc("GET "+metadataPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = io.WriteString(w, l.metadata()) // What can fail is the connection, and then nobody is left to tell.
	})
	calls.HandleFunc("GET "+samlPagePath, l.page)
	return calls
}

// entityID is the server's own name for itself: where its metadata is.
func (l *samlServer) entityID() string { return l.server.URL + metadataPath }

// published are the keys the server has now, the one it signs with first.
func (l *samlServer) published() []CertifiedKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.keys)
}

// signsWith puts other keys in the place of those it has.
func (l *samlServer) signsWith(keys []CertifiedKey) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keys = slices.Clone(keys)
}

// metadata is what the server says of itself: its name, its certificates and its page.
func (l *samlServer) metadata() string {
	var keys strings.Builder
	for _, k := range l.published() {
		fmt.Fprintf(&keys, `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="%s"><ds:X509Data><ds:X509Certificate>%s`+
			`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`,
			samlSigning, base64.StdEncoding.EncodeToString(k.certificate))
	}
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">`+
		`<md:IDPSSODescriptor protocolSupportEnumeration="%s">%s<md:SingleSignOnService `+
		`Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/></md:IDPSSODescriptor></md:EntityDescriptor>`,
		l.entityID(), samlProtocol, keys.String(), l.server.URL+samlPagePath)
}

// page lets in whoever is signed in here, and posts the signed answer to the service. What the real ones show a page of
// their own for, and send nobody back, is refused here with what is wrong.
func (l *samlServer) page(w http.ResponseWriter, r *http.Request) {
	sent := r.URL.Query()
	asked, err := readSAMLRequest(sent.Get("SAMLRequest"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if wrong := l.wrongRequest(asked, sent.Get("RelayState")); wrong != "" {
		http.Error(w, wrong, http.StatusBadRequest)
		return
	}
	account, there := l.signedIn(r)
	if !there {
		http.Error(w, "nobody is signed in here", http.StatusForbidden)
		return
	}
	l.w.secret("the state of a page of "+l.server.Name, sent.Get("RelayState"))
	response, err := l.response(account, asked)
	if err != nil {
		l.fails(w, err)
		return
	}
	if err := sendOn(w, asked.ReturnTo, url.Values{"SAMLResponse": {response}, "RelayState": {sent.Get("RelayState")}}); err != nil {
		l.fails(w, err)
	}
}

// wrongRequest says what is wrong with a request, or nothing.
func (l *samlServer) wrongRequest(asked samlRequest, relayState string) string {
	entityID, returnTo := l.takes()
	switch {
	case asked.Issuer != entityID:
		return "the request is of a service this server does not know"
	case asked.ReturnTo != returnTo:
		return "the request sends people back to an address its service has not named"
	case relayState == "":
		return "the request has no relay state"
	default:
		return ""
	}
}

// samlRequest is what a service asks for: which request it is, whose, and where the answer goes.
type samlRequest struct {
	XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID       string   `xml:"ID,attr"`
	ReturnTo string   `xml:"AssertionConsumerServiceURL,attr"`
	Issuer   string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
}

// readSAMLRequest reads a request as it comes in the address of a page.
func readSAMLRequest(sent string) (samlRequest, error) {
	packed, err := base64.StdEncoding.DecodeString(sent)
	if err != nil {
		return samlRequest{}, fmt.Errorf("the request is not in base64: %w", err)
	}
	text, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(packed)), longestSAMLRequest))
	if err != nil {
		return samlRequest{}, fmt.Errorf("the request cannot be unpacked: %w", err)
	}
	var asked samlRequest
	if err := xml.Unmarshal(text, &asked); err != nil {
		return samlRequest{}, fmt.Errorf("the request cannot be read: %w", err)
	}
	if asked.ID == "" || asked.Issuer == "" {
		return samlRequest{}, errors.New("the request does not say which it is, or whose")
	}
	return asked, nil
}

// samlSaid is one assertion before it is signed. A part that is empty is left out of it.
type samlSaid struct {
	issuer, audience, subject        string
	recipient, inResponseTo, context string
	issued, ends                     time.Time
	attributes                       map[string]any
}

// response is the server's answer for an account, as a browser posts it. The assertion in it is signed.
func (l *samlServer) response(a Account, asked samlRequest) (string, error) {
	said, err := l.says(a, asked)
	if err != nil {
		return "", err
	}
	key := l.published()[0]
	if a.Key != nil {
		key = *a.Key
	}
	assertion := said.assertion()
	if err := key.signs(assertion); err != nil {
		return "", err
	}
	response := etree.NewElement("samlp:Response")
	response.CreateAttr("xmlns:samlp", samlProtocol)
	response.CreateAttr("xmlns:saml", samlAssertion)
	identified(response, said.issued)
	putAttr(response, "Destination", said.recipient)
	putAttr(response, "InResponseTo", said.inResponseTo)
	putText(response, "saml:Issuer", said.issuer)
	response.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").
		CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")
	response.AddChild(assertion)

	written := etree.NewDocumentWithRoot(response)
	// A signature is taken of the text as it is, so nothing in a value may be written another way.
	written.WriteSettings = etree.WriteSettings{CanonicalEndTags: true, CanonicalText: true, CanonicalAttrVal: true}
	text, err := written.WriteToBytes()
	if err != nil {
		return "", fmt.Errorf("writing an answer: %w", err)
	}
	sent := base64.StdEncoding.EncodeToString(text)
	l.w.secret("an answer of "+l.server.Name, sent)
	return sent, nil
}

// says is what the server says of an account, and over it the claims of the journey.
func (l *samlServer) says(a Account, asked samlRequest) (samlSaid, error) {
	now := l.w.Clock.Now()
	claims := map[string]any{
		"iss": l.entityID(), "aud": asked.Issuer, "sub": a.Subject,
		"recipient": asked.ReturnTo, "in_response_to": asked.ID,
		"iat": now, "exp": now.Add(samlGoodFor),
		"email": a.Address, "displayName": a.name(), "firstName": a.firstName(), "lastName": lastName,
	}
	a.addsTo(claims)
	issued, wrongStart := momentOf(claims["iat"])
	ends, wrongEnd := momentOf(claims["exp"])
	if err := errors.Join(wrongStart, wrongEnd); err != nil {
		return samlSaid{}, err
	}
	said := samlSaid{context: samlOneStep, issued: issued, ends: ends, attributes: claims}
	if a.Strong {
		said.context = samlTwoSteps
	}
	for claim, part := range map[string]*string{
		"iss": &said.issuer, "aud": &said.audience, "sub": &said.subject,
		"recipient": &said.recipient, "in_response_to": &said.inResponseTo,
	} {
		if value, there := claims[claim]; there {
			*part = fmt.Sprint(value)
		}
		delete(claims, claim)
	}
	delete(claims, "iat")
	delete(claims, "exp")
	return said, nil
}

// momentOf reads a claim that is a moment: a time, or seconds since 1970 as a token has them. No claim is no moment.
func momentOf(claim any) (time.Time, error) {
	switch at := claim.(type) {
	case nil:
		return time.Time{}, nil
	case time.Time:
		return at, nil
	case int64:
		return time.Unix(at, 0), nil
	case int:
		return time.Unix(int64(at), 0), nil
	default:
		return time.Time{}, fmt.Errorf("a claim that is a moment cannot be %T", claim)
	}
}

// assertion writes what is said, not signed. The element declares every prefix in it itself, as its signature is taken
// of it alone.
func (s samlSaid) assertion() *etree.Element {
	top := etree.NewElement("saml:Assertion")
	top.CreateAttr("xmlns:saml", samlAssertion)
	identified(top, s.issued)
	putText(top, "saml:Issuer", s.issuer)

	subject := top.CreateElement("saml:Subject")
	if name := putText(subject, "saml:NameID", s.subject); name != nil {
		name.CreateAttr("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
	}
	confirmation := subject.CreateElement("saml:SubjectConfirmation")
	confirmation.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	data := confirmation.CreateElement("saml:SubjectConfirmationData")
	putAttr(data, "InResponseTo", s.inResponseTo)
	putAttr(data, "NotOnOrAfter", samlMoment(s.ends))
	putAttr(data, "Recipient", s.recipient)

	conditions := top.CreateElement("saml:Conditions")
	if !s.issued.IsZero() {
		conditions.CreateAttr("NotBefore", samlMoment(s.issued.Add(-samlGoodFor)))
	}
	putAttr(conditions, "NotOnOrAfter", samlMoment(s.ends))
	if s.audience != "" {
		putText(conditions.CreateElement("saml:AudienceRestriction"), "saml:Audience", s.audience)
	}

	statement := top.CreateElement("saml:AuthnStatement")
	putAttr(statement, "AuthnInstant", samlMoment(s.issued))
	putText(statement.CreateElement("saml:AuthnContext"), "saml:AuthnContextClassRef", s.context)

	putAttributes(top, s.attributes)
	return top
}

// putAttributes tells what a server knows of somebody, in the order of the names. What is empty is left out, and the
// whole statement where nothing is left, as the standard has no empty one.
func putAttributes(top *etree.Element, attributes map[string]any) {
	var statement *etree.Element
	for _, name := range slices.Sorted(maps.Keys(attributes)) {
		values, several := attributes[name].([]string)
		if !several {
			values = []string{fmt.Sprint(attributes[name])}
		}
		values = slices.DeleteFunc(slices.Clone(values), func(value string) bool { return value == "" })
		if len(values) == 0 {
			continue
		}
		if statement == nil {
			statement = top.CreateElement("saml:AttributeStatement")
		}
		attribute := statement.CreateElement("saml:Attribute")
		attribute.CreateAttr("Name", name)
		for _, value := range values {
			putText(attribute, "saml:AttributeValue", value)
		}
	}
}

// identified gives an element an id of its own and says when it was made. An id may not begin with a digit.
func identified(el *etree.Element, issued time.Time) {
	el.CreateAttr("ID", "_"+rand.Text())
	el.CreateAttr("Version", "2.0")
	putAttr(el, "IssueInstant", samlMoment(issued))
}

// putAttr sets an attribute that has a value.
func putAttr(el *etree.Element, name, value string) {
	if value != "" {
		el.CreateAttr(name, value)
	}
}

// putText adds an element with a text in it, and returns it. Where there is no text it adds none.
func putText(el *etree.Element, name, text string) *etree.Element {
	if text == "" {
		return nil
	}
	added := el.CreateElement(name)
	added.SetText(text)
	return added
}

// samlMoment writes a moment as SAML has it, and nothing where there is none.
func samlMoment(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format("2006-01-02T15:04:05.000Z")
}

// A signature covers one element, which it names by its id. What is signed of it is its first part, which is written
// here in the canonical form it names, so these bytes are those a reader checks.
const (
	samlSignedInfo = `<ds:SignedInfo xmlns:ds="` + samlSigning + `">` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
		`<ds:Reference URI="#%s"><ds:Transforms>` +
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>` +
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
		`<ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	samlSignature = `<ds:Signature xmlns:ds="` + samlSigning + `">%s<ds:SignatureValue>%s</ds:SignatureValue>` +
		`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`
)

// signs puts a signature into an element, right after its issuer, or first where it names none.
func (k CertifiedKey) signs(el *etree.Element) error {
	canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(el.Copy())
	if err != nil {
		return fmt.Errorf("bringing an assertion into its canonical form: %w", err)
	}
	covered := sha256.Sum256(canonical)
	info := fmt.Sprintf(samlSignedInfo, el.SelectAttrValue("ID", ""), base64.StdEncoding.EncodeToString(covered[:]))
	digest := sha256.Sum256([]byte(info))
	value, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, digest[:])
	if err != nil {
		return fmt.Errorf("signing an assertion: %w", err)
	}
	signature := etree.NewDocument()
	if err := signature.ReadFromString(fmt.Sprintf(samlSignature, info,
		base64.StdEncoding.EncodeToString(value), base64.StdEncoding.EncodeToString(k.certificate))); err != nil {
		return fmt.Errorf("reading a signature: %w", err)
	}
	at := 0
	if issuer := el.SelectElement("saml:Issuer"); issuer != nil {
		at = issuer.Index() + 1
	}
	el.InsertChildAt(at, signature.Root())
	return nil
}
