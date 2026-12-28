// Package samlapp reads and writes the messages of SAML apps: their requests to let somebody in or out, and the signed
// answers. It is pure. It knows no project, no person and no rule, and reads no clock.
//
// The signatures are made and checked by github.com/russellhaering/goxmldsig, over the canonical form of the element
// they cover. A document is read once and only one way: whatever could be read in two ways is refused before anything
// in it is believed.
package samlapp

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// How large a message may be: as it was sent, and unpacked.
const (
	MaxSentBytes = 64 << 10
	maxDocBytes  = 256 << 10
)

// SkewMs is how far an app's clock may be from this server's.
const SkewMs = 60_000

// freshForMs is how long after it was made a message is still taken.
const freshForMs = 5 * 60 * 1000

// maxIDLength is how many characters the id of a message may have. The answer repeats it.
const maxIDLength = 256

// The spaces of names of the standards.
const (
	protocolSpace  = "urn:oasis:names:tc:SAML:2.0:protocol"
	assertionSpace = "urn:oasis:names:tc:SAML:2.0:assertion"
	metadataSpace  = "urn:oasis:names:tc:SAML:2.0:metadata"
	signatureSpace = "http://www.w3.org/2000/09/xmldsig#"
)

// The two ways a browser brings a message: in an address, and in a form.
const (
	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindingPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

// samlVersion is the one version there is.
const samlVersion = "2.0"

// What a signature does to an element before its digest is taken, as the standard names it.
const (
	transformEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	transformExclusive = "http://www.w3.org/2001/10/xml-exc-c14n#"
)

// signatureMethods are the ways an app may sign, by the names of the standard. SHA-1 is not among them.
var signatureMethods = map[string]x509.SignatureAlgorithm{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   x509.SHA256WithRSA,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   x509.SHA384WithRSA,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   x509.SHA512WithRSA,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": x509.ECDSAWithSHA256,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": x509.ECDSAWithSHA384,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": x509.ECDSAWithSHA512,
}

// digestMethods are the digests a signature may cover a message by: SHA-256, SHA-384 and SHA-512.
var digestMethods = []string{
	"http://www.w3.org/2001/04/xmlenc#sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512",
}

var (
	errUnreadable  = errors.New("the message is not a document that can be read")
	errTwoReadings = errors.New("the message could be read in more than one way")
	errNotSigned   = errors.New("the message is not signed by this app")
	errOtherMethod = errors.New("the message is signed in a way that is not taken")
)

// Sent is a message as a browser brought it.
type Sent struct {
	// App is the client id in the address the message came to, and empty at the plain address.
	App string
	// Message is the value of SAMLRequest, as it came.
	Message    string
	RelayState string
	// Query is the query as it was sent, for a message in an address: its signature covers the very characters. It is
	// empty for one in a form.
	Query string
	// SigAlg and Signature are for a message in an address, and empty where it is not signed.
	SigAlg    string
	Signature string
}

// Asked is what an app asks when it wants somebody let in. Every field is the app's word until Verify and Fresh have passed.
type Asked struct {
	ID          string
	EntityID    string
	ACSURL      string
	ACSIndex    string
	Destination string
	IssuedAtMs  int64
	// Force asks for a sign-in made now, and Passive for an answer without showing the person anything.
	Force   bool
	Passive bool
}

// Leaving is what an app asks when somebody signs out in it. SessionIndex is the app session's id.
type Leaving struct {
	ID          string
	EntityID    string
	Destination string
	IssuedAtMs  int64
	// EndsAtMs is when the app takes its word back, or 0 where it does not say.
	EndsAtMs     int64
	NameID       string
	SessionIndex string
}

// Unpack returns the document of a message. In an address it is packed small, and what it unpacks to is counted, so a
// small message cannot fill the memory. In a form it is not packed.
func Unpack(s Sent) ([]byte, error) {
	inAddress := s.Query != ""
	switch {
	case s.Message == "":
		return nil, errors.New("there is no message")
	case len(s.Message) > MaxSentBytes:
		return nil, errors.New("the message is too large")
	// The decoder passes over line ends, which only a form may have.
	case inAddress && strings.ContainsAny(s.Message, "\r\n"):
		return nil, errors.New("the message is not base64")
	}
	doc, err := base64.StdEncoding.DecodeString(s.Message)
	if err != nil {
		return nil, errors.New("the message is not base64")
	}
	if !inAddress {
		return doc, nil
	}
	doc, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(doc)), maxDocBytes+1))
	if err != nil {
		return nil, errors.New("the message cannot be unpacked")
	}
	if len(doc) > maxDocBytes {
		return nil, errors.New("the message is too large")
	}
	return doc, nil
}

// oneReading refuses a document that could be read in more than one way.
//
// The document is read by its tokens first, and only then as the tree that signatures are checked on. Written out again,
// that tree must name the same things: where it does not, the two readers took the document differently.
func oneReading(doc []byte, top string) error {
	names, err := namesIn(doc, top)
	if err != nil {
		return err
	}
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil {
		return errUnreadable
	}
	again, err := tree.WriteToBytes()
	if err != nil {
		return errUnreadable
	}
	same, err := namesIn(again, top)
	if err != nil || !slices.Equal(same, names) {
		return errTwoReadings
	}
	return nil
}

// ReadRequest returns what an app asks, and believes none of it. An error names what is wrong and never repeats what it
// held.
func ReadRequest(doc []byte) (Asked, error) {
	m, err := readMessage(doc, "AuthnRequest")
	if err != nil {
		return Asked{}, err
	}
	if binding := attributeOf(m.top, "ProtocolBinding"); binding != "" && binding != bindingPost {
		return Asked{}, errors.New("the message asks for another ProtocolBinding than HTTP-POST")
	}
	force, err := isTrue(m.top, "ForceAuthn")
	if err != nil {
		return Asked{}, err
	}
	passive, err := isTrue(m.top, "IsPassive")
	if err != nil {
		return Asked{}, err
	}
	return Asked{
		ID: m.id, EntityID: m.entityID, Destination: m.destination, IssuedAtMs: m.issuedAtMs,
		ACSURL:   attributeOf(m.top, "AssertionConsumerServiceURL"),
		ACSIndex: attributeOf(m.top, "AssertionConsumerServiceIndex"),
		Force:    force, Passive: passive,
	}, nil
}

// ReadLeaving returns what an app says when somebody signs out in it, and believes none of it. It must name one session:
// an app that names none would have every session of the person ended.
func ReadLeaving(doc []byte) (Leaving, error) {
	m, err := readMessage(doc, "LogoutRequest")
	if err != nil {
		return Leaving{}, err
	}
	leaving := Leaving{ID: m.id, EntityID: m.entityID, Destination: m.destination, IssuedAtMs: m.issuedAtMs}
	if ends := attributeOf(m.top, "NotOnOrAfter"); ends != "" {
		if leaving.EndsAtMs, err = timeOf(ends); err != nil {
			return Leaving{}, errors.New("the message has a NotOnOrAfter that is not a time in UTC")
		}
	}
	if leaving.NameID, err = valueIn(m.top, assertionSpace, "NameID"); err != nil {
		return Leaving{}, err
	}
	if leaving.SessionIndex, err = valueIn(m.top, protocolSpace, "SessionIndex"); err != nil {
		return Leaving{}, err
	}
	return leaving, nil
}

// message is what every message of an app has.
type message struct {
	top         *etree.Element
	id          string
	entityID    string
	destination string
	issuedAtMs  int64
}

func readMessage(doc []byte, kind string) (message, error) {
	if err := oneReading(doc, kind); err != nil {
		return message{}, err
	}
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil {
		return message{}, errUnreadable
	}
	m := message{top: tree.Root()}
	if attributeOf(m.top, "Version") != samlVersion {
		return message{}, errors.New("the message is of another Version than " + samlVersion)
	}
	m.id, m.destination = attributeOf(m.top, "ID"), attributeOf(m.top, "Destination")
	if !goodID(m.id) {
		return message{}, errors.New("the message has no ID that XML allows")
	}
	var err error
	if m.issuedAtMs, err = timeOf(attributeOf(m.top, "IssueInstant")); err != nil {
		return message{}, errors.New("the message has no IssueInstant that is a time in UTC")
	}
	if m.entityID, err = valueIn(m.top, assertionSpace, "Issuer"); err != nil {
		return message{}, err
	}
	return m, nil
}

// attributeOf returns an attribute of the element itself, and none that belongs to another space of names.
func attributeOf(element *etree.Element, name string) string {
	for _, a := range element.Attr {
		if a.Space == "" && a.Key == name {
			return a.Value
		}
	}
	return ""
}

// valueIn returns the text of the one child of this name. None, two, an empty one and one that holds more than text are
// refused alike.
func valueIn(element *etree.Element, space, tag string) (string, error) {
	var values []string
	for _, child := range element.ChildElements() {
		if child.Tag != tag || child.NamespaceURI() != space {
			continue
		}
		value := strings.Trim(child.Text(), blank)
		if len(child.ChildElements()) > 0 {
			value = ""
		}
		values = append(values, value)
	}
	if len(values) != 1 || values[0] == "" {
		return "", errors.New("the message does not have one " + tag + " with a value")
	}
	return values[0], nil
}

// isTrue reads an attribute that says yes or no, and is no where it is not there.
func isTrue(element *etree.Element, name string) (bool, error) {
	switch attributeOf(element, name) {
	case "true", "1":
		return true, nil
	case "false", "0", "":
		return false, nil
	}
	return false, errors.New("the message has a " + name + " that is neither true nor false")
}

// timeOf reads a moment. The standard has every one in UTC, with nothing about a place.
func timeOf(value string) (int64, error) {
	at, err := time.Parse(time.RFC3339, value)
	if err != nil || !strings.HasSuffix(value, "Z") {
		return 0, errors.New("not a time in UTC")
	}
	return at.UnixMilli(), nil
}

// goodID says whether XML allows an id: a letter or "_", and then letters, digits, "-", "_" and ".".
func goodID(id string) bool {
	if id == "" || utf8.RuneCountInString(id) > maxIDLength {
		return false
	}
	for i, r := range id {
		if r == '_' || unicode.IsLetter(r) {
			continue
		}
		if i == 0 || r != '-' && r != '.' && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// Verify says whether a message was signed by the app whose certificate this is, and returns the document its signature
// covers. That one is to be read from here on, and never the one that came. doc is one that ReadRequest or ReadLeaving
// took, so no two of its elements have one id.
//
// Only the key of the certificate counts, and not its time: the app's owner gave it by hand.
func Verify(s Sent, doc []byte, cert *x509.Certificate) ([]byte, error) {
	if s.Query != "" {
		if err := verifyQuery(s, cert); err != nil {
			return nil, err
		}
		return Unpack(s)
	}
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(doc); err != nil || tree.Root() == nil {
		return nil, errUnreadable
	}
	top := tree.Root()
	signature := onlySignature(top)
	if signature == nil {
		return nil, errNotSigned
	}
	if err := prepare(signature, attributeOf(top, "ID"), cert); err != nil {
		return nil, err
	}
	checks := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	checks.Clock = dsig.NewFakeClockAt(cert.NotBefore)
	covered, err := checks.Validate(top)
	if err != nil {
		return nil, errNotSigned
	}
	return written(covered)
}

// onlySignature returns the signature of a message, or nil unless it is the only one in the whole document and stands
// right under the top.
func onlySignature(top *etree.Element) *etree.Element {
	var found []*etree.Element
	for level := []*etree.Element{top}; len(level) > 0; {
		var below []*etree.Element
		for _, element := range level {
			if element.Tag == "Signature" {
				found = append(found, element)
			}
			below = append(below, element.ChildElements()...)
		}
		level = below
	}
	if len(found) != 1 || found[0].Parent() != top || found[0].NamespaceURI() != signatureSpace {
		return nil
	}
	return found[0]
}

// prepare makes a signature ready to be checked with the app's own certificate. What it says of keys is thrown away. It
// must cover the whole element with this id and nothing else, in the one form SAML has for it, by digests that are taken.
func prepare(signature *etree.Element, id string, cert *x509.Certificate) error {
	for _, child := range signature.ChildElements() {
		if child.Tag == "KeyInfo" {
			signature.RemoveChild(child)
		}
	}
	info := holds(signature, "SignedInfo", "SignatureValue")
	if info == nil {
		return errNotSigned
	}
	method := holds(info[0], "CanonicalizationMethod", "SignatureMethod", "Reference")
	if method == nil || attributeOf(method[2], "URI") != "#"+id {
		return errNotSigned
	}
	covers := holds(method[2], "Transforms", "DigestMethod", "DigestValue")
	if covers == nil {
		return errNotSigned
	}
	transforms := holds(covers[0], "Transform", "Transform")
	if transforms == nil {
		return errNotSigned
	}
	algorithm := func(element *etree.Element) string { return attributeOf(element, "Algorithm") }
	_, taken := signatureMethods[algorithm(method[1])]
	if !taken || !slices.Contains(digestMethods, algorithm(covers[1])) || !isExclusive(algorithm(method[0])) ||
		algorithm(transforms[0]) != transformEnveloped || !isExclusive(algorithm(transforms[1])) {
		return errOtherMethod
	}
	value, err := signatureOf(info[1].Text(), cert)
	if err != nil {
		return err
	}
	info[1].SetText(base64.StdEncoding.EncodeToString(value))
	return nil
}

// holds returns the elements inside one of a signature, or nil unless they are exactly these, in this order.
func holds(element *etree.Element, tags ...string) []*etree.Element {
	children := element.ChildElements()
	same := slices.EqualFunc(children, tags, func(child *etree.Element, tag string) bool {
		return child.Tag == tag && child.NamespaceURI() == signatureSpace
	})
	if !same {
		return nil
	}
	return children
}

// isExclusive says whether an algorithm is the exclusive canonical form, with or without comments.
func isExclusive(algorithm string) bool {
	return strings.TrimSuffix(algorithm, "WithComments") == transformExclusive
}

// signatureOf reads the value of a signature, in the form a certificate checks. The standard writes one of ECDSA as its
// two numbers side by side, and the checks want them as ASN.1.
func signatureOf(value string, cert *x509.Certificate) ([]byte, error) {
	signature, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value), ""))
	if err != nil || len(signature) == 0 {
		return nil, errNotSigned
	}
	key, isECDSA := cert.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA {
		return signature, nil
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	if len(signature) != 2*size {
		return nil, errNotSigned
	}
	inASN1, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]),
	})
	if err != nil {
		return nil, errNotSigned
	}
	return inASN1, nil
}

// verifyQuery checks the signature of a message in an address. It covers the characters as they were sent, in the
// standard's order and not in that of the query. What it covers must be what was read: a parameter that comes twice, or
// is another in the query than in the message, is refused.
func verifyQuery(s Sent, cert *x509.Certificate) error {
	raw := map[string]string{}
	for part := range strings.SplitSeq(s.Query, "&") {
		name, value, _ := strings.Cut(part, "=")
		plain, err := url.QueryUnescape(name)
		if err != nil {
			return errUnreadable
		}
		if _, twice := raw[plain]; twice {
			return errTwoReadings
		}
		raw[plain] = value
	}
	for name, read := range map[string]string{
		"SAMLRequest": s.Message, "RelayState": s.RelayState, "SigAlg": s.SigAlg, "Signature": s.Signature,
	} {
		if value, err := url.QueryUnescape(raw[name]); err != nil || value != read {
			return errTwoReadings
		}
	}

	covered := "SAMLRequest=" + raw["SAMLRequest"]
	if relayState, given := raw["RelayState"]; given {
		covered += "&RelayState=" + relayState
	}
	covered += "&SigAlg=" + raw["SigAlg"]

	if s.Signature == "" {
		return errNotSigned
	}
	method, taken := signatureMethods[s.SigAlg]
	if !taken {
		return errOtherMethod
	}
	signature, err := signatureOf(s.Signature, cert)
	if err != nil {
		return err
	}
	if err := cert.CheckSignature(method, []byte(covered), signature); err != nil {
		return errNotSigned
	}
	return nil
}

// Fresh says whether a message was made just now and for this address. One that is signed must name the address, so
// that nobody hands one made for another service to this one.
func Fresh(issuedAtMs, nowMs int64, destination, want string, signed bool) error {
	switch {
	case issuedAtMs < nowMs-freshForMs:
		return errors.New("the message is too old")
	case issuedAtMs > nowMs+SkewMs:
		return errors.New("the message is from a time that is not yet")
	case destination == "" && signed:
		return errors.New("the message is signed and has no Destination")
	case destination != "" && destination != want:
		return errors.New("the message has another Destination")
	}
	return nil
}
