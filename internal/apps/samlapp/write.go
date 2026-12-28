package samlapp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/elloloop/identity/pkg/samlidp"
)

// The two forms a person's name can have.
const (
	FormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	FormatEmail      = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
)

// The words an answer that lets nobody in says.
const (
	StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive" //nolint:gosec // G101: a word of SAML, not a credential.
	StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
)

// The first word of an answer: that it is as was asked, or that it cannot be.
const (
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	statusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"
)

// How somebody proved who they are, as an app reads it.
const (
	classOneStep  = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	classTwoSteps = "https://refeds.org/profile/mfa"
)

const (
	confirmedByBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // G101: a word of SAML, not a credential.
	attributeBasic    = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
)

// Entry is what the assertion says of somebody who is let in.
type Entry struct {
	// EntityID is this service's, for the project, and Audience the app's.
	EntityID string
	Audience string
	ACSURL   string
	// InResponseTo is the id of the app's request. There is no answer without a request.
	InResponseTo string
	NameID       string
	Format       string
	// SessionIndex is the app session's id. The word that it ended carries the same.
	SessionIndex string
	// Attributes are sent in the order given, each with all its values.
	Attributes []Attribute
	// TwoSteps says that two steps opened the door.
	TwoSteps   bool
	SignedInMs int64
	NowMs      int64
	EndsAtMs   int64
}

// Attribute is one thing an app is told, by its name.
type Attribute struct {
	Name   string
	Values []string
}

// entryLastsMs is how long an app has to take an answer. The session that begins by it lasts until EndsAtMs.
const entryLastsMs = 2 * 60 * 1000

// goneLastsMs is how long an app may take the word that a session ended.
const goneLastsMs = 5 * 60 * 1000

// Answer returns the signed answer that lets somebody into an app. The assertion is signed by itself and the answer
// around it once more, as some apps check the one and some the other. An app that asked for a certain kind of sign-in
// is told what kind it was, and is not promised the one it asked for.
//
// Every value goes in as text, by the library, so nothing somebody typed becomes a tag.
func Answer(e Entry, pair samlidp.KeyPair) ([]byte, error) {
	assertion, err := sign(assertionOf(e), pair)
	if err != nil {
		return nil, fmt.Errorf("signing the assertion of an answer: %w", err)
	}
	response := newAnswer("Response", e.EntityID, e.ACSURL, e.InResponseTo, e.NowMs, statusSuccess)
	response.AddChild(assertion)
	return signed(response, pair)
}

// assertionOf says who is let in, by whom, to which app and for how long.
func assertionOf(e Entry) *etree.Element {
	takenUntil := instant(e.NowMs + entryLastsMs)

	assertion := etree.NewElement("saml:Assertion")
	assertion.CreateAttr("xmlns:saml", assertionSpace)
	identify(assertion, e.EntityID, e.NowMs)

	subject := assertion.CreateElement("saml:Subject")
	addName(subject, e.NameID, e.Format)
	confirmation := subject.CreateElement("saml:SubjectConfirmation")
	confirmation.CreateAttr("Method", confirmedByBearer)
	data := confirmation.CreateElement("saml:SubjectConfirmationData")
	data.CreateAttr("InResponseTo", e.InResponseTo)
	data.CreateAttr("NotOnOrAfter", takenUntil)
	data.CreateAttr("Recipient", e.ACSURL)

	conditions := assertion.CreateElement("saml:Conditions")
	conditions.CreateAttr("NotBefore", instant(e.NowMs-SkewMs))
	conditions.CreateAttr("NotOnOrAfter", takenUntil)
	conditions.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(e.Audience)

	statement := assertion.CreateElement("saml:AuthnStatement")
	statement.CreateAttr("AuthnInstant", instant(e.SignedInMs))
	statement.CreateAttr("SessionIndex", e.SessionIndex)
	statement.CreateAttr("SessionNotOnOrAfter", instant(e.EndsAtMs))
	class := classOneStep
	if e.TwoSteps {
		class = classTwoSteps
	}
	statement.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").SetText(class)

	addAttributes(assertion, e.Attributes)
	return assertion
}

// addAttributes adds what an app is told of somebody. One without a value is left out, and so is the whole statement
// where nothing is told: the standard allows no empty one.
func addAttributes(assertion *etree.Element, attributes []Attribute) {
	var statement *etree.Element
	for _, a := range attributes {
		if len(a.Values) == 0 {
			continue
		}
		if statement == nil {
			statement = assertion.CreateElement("saml:AttributeStatement")
		}
		attribute := statement.CreateElement("saml:Attribute")
		attribute.CreateAttr("Name", a.Name)
		attribute.CreateAttr("NameFormat", attributeBasic)
		for _, value := range a.Values {
			attribute.CreateElement("saml:AttributeValue").SetText(value)
		}
	}
}

// Refusal returns the signed answer that lets nobody in. It says nothing of the person.
func Refusal(entityID, acsURL, inResponseTo, status string, nowMs int64, pair samlidp.KeyPair) ([]byte, error) {
	return signed(newAnswer("Response", entityID, acsURL, inResponseTo, nowMs, statusResponder, status), pair)
}

// Gone is the word to an app that somebody's session ended.
type Gone struct {
	EntityID     string
	Destination  string
	NameID       string
	Format       string
	SessionIndex string
	NowMs        int64
}

// SignOut returns the signed word to an app that somebody's session ended.
func SignOut(g Gone, pair samlidp.KeyPair) ([]byte, error) {
	request := newMessage("LogoutRequest", g.EntityID, g.Destination, g.NowMs)
	request.CreateAttr("NotOnOrAfter", instant(g.NowMs+goneLastsMs))
	addName(request, g.NameID, g.Format)
	request.CreateElement("samlp:SessionIndex").SetText(g.SessionIndex)
	return signed(request, pair)
}

// SignedOut returns the signed answer to an app in which somebody signed out.
func SignedOut(entityID, destination, inResponseTo string, nowMs int64, pair samlidp.KeyPair) ([]byte, error) {
	return signed(newAnswer("LogoutResponse", entityID, destination, inResponseTo, nowMs, statusSuccess), pair)
}

// newMessage begins a message of the protocol.
func newMessage(kind, entityID, destination string, nowMs int64) *etree.Element {
	message := etree.NewElement("samlp:" + kind)
	message.CreateAttr("xmlns:samlp", protocolSpace)
	message.CreateAttr("xmlns:saml", assertionSpace)
	message.CreateAttr("Destination", destination)
	identify(message, entityID, nowMs)
	return message
}

// newAnswer begins an answer to a request, with its status: a first word, and one that says more inside it.
func newAnswer(kind, entityID, destination, inResponseTo string, nowMs int64, status ...string) *etree.Element {
	answer := newMessage(kind, entityID, destination, nowMs)
	answer.CreateAttr("InResponseTo", inResponseTo)
	at := answer.CreateElement("samlp:Status")
	for _, word := range status {
		at = at.CreateElement("samlp:StatusCode")
		at.CreateAttr("Value", word)
	}
	return answer
}

// identify gives an element an id of its own, the moment it was made and who made it. The one who made it comes first
// in it, and the signature right after.
func identify(element *etree.Element, entityID string, nowMs int64) {
	element.CreateAttr("ID", "_"+rand.Text())
	element.CreateAttr("Version", samlVersion)
	element.CreateAttr("IssueInstant", instant(nowMs))
	element.CreateElement("saml:Issuer").SetText(entityID)
}

func addName(element *etree.Element, name, format string) {
	nameID := element.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", format)
	nameID.SetText(name)
}

// instant writes a moment as the standard has it: in UTC, to the thousandth of a second.
func instant(atMs int64) string {
	return time.UnixMilli(atMs).UTC().Format("2006-01-02T15:04:05.000Z")
}

// About is what an app reads to know this service. Each address takes both ways a browser may bring a message.
type About struct {
	EntityID string
	SSOURL   string
	SLOURL   string
	// CertsDER are the certificate in use first, and then the one before it while it is still published.
	CertsDER [][]byte
}

// Metadata returns the document an app reads to know this service. It is not signed: it is fetched over https from the
// entity's own address. It asks no app to sign its requests, as one that signs is held to it by its own setting.
func Metadata(a About) ([]byte, error) {
	entity := etree.NewElement("md:EntityDescriptor")
	entity.CreateAttr("xmlns:md", metadataSpace)
	entity.CreateAttr("entityID", a.EntityID)
	provider := entity.CreateElement("md:IDPSSODescriptor")
	provider.CreateAttr("WantAuthnRequestsSigned", "false")
	provider.CreateAttr("protocolSupportEnumeration", protocolSpace)

	// The standard fixes the order of what follows.
	for _, der := range a.CertsDER {
		key := provider.CreateElement("md:KeyDescriptor")
		key.CreateAttr("use", "signing")
		info := key.CreateElement("ds:KeyInfo")
		info.CreateAttr("xmlns:ds", signatureSpace)
		info.CreateElement("ds:X509Data").CreateElement("ds:X509Certificate").SetText(base64.StdEncoding.EncodeToString(der))
	}
	addServices(provider, "md:SingleLogoutService", a.SLOURL)
	for _, format := range []string{FormatPersistent, FormatEmail} {
		provider.CreateElement("md:NameIDFormat").SetText(format)
	}
	addServices(provider, "md:SingleSignOnService", a.SSOURL)
	return written(entity)
}

func addServices(provider *etree.Element, tag, location string) {
	for _, binding := range []string{bindingRedirect, bindingPost} {
		service := provider.CreateElement(tag)
		service.CreateAttr("Binding", binding)
		service.CreateAttr("Location", location)
	}
}

// signed returns the document of a message with its signature in it.
func signed(message *etree.Element, pair samlidp.KeyPair) ([]byte, error) {
	message, err := sign(message, pair)
	if err != nil {
		return nil, fmt.Errorf("signing a message to an app: %w", err)
	}
	return written(message)
}

// sign puts an enveloped signature into an element, where the schema wants it: right after its Issuer. The element is
// brought into its canonical form by it, and is the one returned.
func sign(element *etree.Element, pair samlidp.KeyPair) (*etree.Element, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(pair.KeyDER)
	if err != nil {
		return nil, errors.New("the private key cannot be read")
	}
	key, isRSA := parsed.(*rsa.PrivateKey)
	if !isRSA {
		return nil, errors.New("the private key is not one of RSA")
	}
	if element.SelectAttrValue("ID", "") == "" {
		return nil, errors.New("the element has no id for the signature to name")
	}
	var issuer *etree.Element
	for _, child := range element.ChildElements() {
		switch child.Tag {
		case "Issuer":
			issuer = child
		case "Signature":
			return nil, errors.New("the element is signed already")
		}
	}
	if issuer == nil {
		return nil, errors.New("the element does not say who made it")
	}

	signing := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{pair.CertDER}, PrivateKey: key,
	}))
	signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signature, err := signing.ConstructSignature(element, true)
	if err != nil {
		return nil, fmt.Errorf("making a signature: %w", err)
	}
	element.InsertChildAt(issuer.Index()+1, signature)
	return element, nil
}

// written writes a document the way signatures are taken of it, so that a return, a tab or a line end in a value stays
// what it is.
func written(top *etree.Element) ([]byte, error) {
	doc := etree.NewDocument()
	doc.WriteSettings = etree.WriteSettings{CanonicalEndTags: true, CanonicalText: true, CanonicalAttrVal: true}
	doc.SetRoot(top)
	text, err := doc.WriteToBytes()
	if err != nil {
		return nil, fmt.Errorf("writing a message: %w", err)
	}
	return text, nil
}
