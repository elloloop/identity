//go:build e2e || load

package ways

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/elloloop/identity/internal/apps"
)

const (
	// samlSuccess is the status of an answer that lets somebody in, or that signed them out.
	samlSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	// samlByECDSA is how an app signs what it asks in an address.
	samlByECDSA = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
)

// appSAML is what an app that speaks SAML has besides its server: a key of its own, by which it signs what it asks.
type appSAML struct {
	a   *App
	key *ecdsa.PrivateKey
	// certificate is for the key, as the app's metadata has it.
	certificate string

	// mu guards seen, which are the certificates the service has ever shown it.
	mu   sync.Mutex
	seen []*x509.Certificate
}

func newAppSAML(a *App) *appSAML {
	a.w.T.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		a.w.T.Fatalf("making the key of %s: %v", a.Server.Name, err)
	}
	template := certificateFor(a.Server.Name)
	made, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		a.w.T.Fatalf("making the certificate of %s: %v", a.Server.Name, err)
	}
	return &appSAML{a: a, key: key, certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: made}))}
}

// entity is what the app calls itself.
func (s *appSAML) entity() string { return s.a.Server.URL + "/saml" }

// message is a request of the app's, which goes to one address of the service.
func (s *appSAML) message(kind, id, to string) *etree.Element {
	message := etree.NewElement("samlp:" + kind)
	message.CreateAttr("xmlns:samlp", samlProtocol)
	message.CreateAttr("xmlns:saml", samlAssertion)
	message.CreateAttr("ID", id)
	message.CreateAttr("Version", "2.0")
	message.CreateAttr("IssueInstant", s.a.w.Clock.Now().UTC().Format(time.RFC3339))
	message.CreateAttr("Destination", to)
	message.CreateElement("saml:Issuer").SetText(s.entity())
	return message
}

// asksToOpen is the address that asks the service to let somebody in.
func (s *appSAML) asksToOpen(id, state string) (string, error) {
	return s.signed(s.opening(id), state)
}

// opening is the request to let somebody in, not signed yet.
func (s *appSAML) opening(id string) *etree.Element {
	asks := s.message("AuthnRequest", id, s.a.atService(s.a.samlPath(apps.SAMLSSOPath)))
	asks.CreateAttr("AssertionConsumerServiceURL", s.a.Server.URL+appBack)
	return asks
}

// asksToLeave is the address that asks the service to end the session of somebody who signs out of the app.
func (s *appSAML) asksToLeave(id, state string, in appSession) (string, error) {
	asks := s.message("LogoutRequest", id, s.a.atService(s.a.samlPath(apps.SAMLSLOPath)))
	name := asks.CreateElement("saml:NameID")
	name.CreateAttr("Format", in.format)
	name.SetText(in.who.User)
	asks.CreateElement("samlp:SessionIndex").SetText(in.id)
	return s.signed(asks, state)
}

// signed puts a request into the address it goes to, with the app's signature over it: SAML's binding for a redirect.
func (s *appSAML) signed(message *etree.Element, state string) (string, error) {
	tree := etree.NewDocument()
	tree.SetRoot(message)
	text, err := tree.WriteToBytes()
	if err != nil {
		return "", fmt.Errorf("write a message of SAML: %w", err)
	}
	return s.signs(text, samlWord(message, "Destination"), state)
}

// signs is signed for a text that need not be a message, and goes to an address that it need not name.
func (s *appSAML) signs(text []byte, to, state string) (string, error) {
	packed, err := samlDeflated(text)
	if err != nil {
		return "", err
	}
	query := "SAMLRequest=" + url.QueryEscape(packed) + "&RelayState=" + url.QueryEscape(state) + "&SigAlg=" + url.QueryEscape(samlByECDSA)
	digest := sha256.Sum256([]byte(query))
	first, second, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign a request of SAML: %w", err)
	}
	// The two halves stand side by side in it, each as long as the key.
	signature := make([]byte, 64)
	first.FillBytes(signature[:32])
	second.FillBytes(signature[32:])
	return to + "?" + query + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature)), nil
}

// samlDeflated is a text as an address has it: made small, and then in base64.
func samlDeflated(text []byte) (string, error) {
	var small bytes.Buffer
	pack, err := flate.NewWriter(&small, flate.DefaultCompression)
	if err != nil {
		return "", fmt.Errorf("make a message small: %w", err)
	}
	_, err = pack.Write(text)
	if err := errors.Join(err, pack.Close()); err != nil {
		return "", fmt.Errorf("make a message small: %w", err)
	}
	return base64.StdEncoding.EncodeToString(small.Bytes()), nil
}

// samlTop reads the top of a message that came in a form.
func samlTop(field string) (*etree.Element, error) {
	text, err := base64.StdEncoding.DecodeString(field)
	if err != nil {
		return nil, fmt.Errorf("read a message of SAML: %w", err)
	}
	return samlRoot(text)
}

func samlRoot(text []byte) (*etree.Element, error) {
	tree := etree.NewDocument()
	if err := tree.ReadFromBytes(text); err != nil {
		return nil, fmt.Errorf("read a message of SAML: %w", err)
	}
	if tree.Root() == nil {
		return nil, errors.New("the message of SAML is empty")
	}
	return tree.Root(), nil
}

// samlAll are the elements with a tag right inside another.
func samlAll(inside *etree.Element, tag string) []*etree.Element {
	if inside == nil {
		return nil
	}
	return slices.DeleteFunc(inside.ChildElements(), func(e *etree.Element) bool { return e.Tag != tag })
}

// samlAt goes down from an element by the first with each tag, and is nil where there is none.
func samlAt(top *etree.Element, tags ...string) *etree.Element {
	for _, tag := range tags {
		found := samlAll(top, tag)
		if len(found) == 0 {
			return nil
		}
		top = found[0]
	}
	return top
}

// samlText is what stands in an element that samlAt finds, or nothing.
func samlText(top *etree.Element, tags ...string) string {
	found := samlAt(top, tags...)
	if found == nil {
		return ""
	}
	return strings.TrimSpace(found.Text())
}

// samlWord is an attribute of an element, and empty where either is not there.
func samlWord(e *etree.Element, name string) string {
	if e == nil {
		return ""
	}
	return e.SelectAttrValue(name, "")
}

// samlTime is a time in an attribute. One that is not there is the zero time, which is before every other.
func samlTime(e *etree.Element, name string) time.Time {
	at, err := time.Parse(time.RFC3339, samlWord(e, name))
	if err != nil {
		return time.Time{}
	}
	return at
}

// shownNow are the certificates in the metadata the service publishes at this moment, the one it signs with first.
func (s *appSAML) shownNow(ctx context.Context) ([]*x509.Certificate, error) {
	text, err := s.a.fetches(ctx, s.a.samlPath(apps.SAMLMetaPath))
	if err != nil {
		return nil, err
	}
	shown, err := samlCertificates(text)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, one := range shown {
		if !slices.ContainsFunc(s.seen, one.Equal) {
			s.seen = append(s.seen, one)
		}
	}
	return shown, nil
}

// samlCertificates are those in a document of metadata, in its order.
func samlCertificates(metadata []byte) ([]*x509.Certificate, error) {
	top, err := samlRoot(metadata)
	if err != nil {
		return nil, err
	}
	var shown []*x509.Certificate
	for _, key := range samlAll(samlAt(top, "IDPSSODescriptor"), "KeyDescriptor") {
		der, err := base64.StdEncoding.DecodeString(samlText(key, "KeyInfo", "X509Data", "X509Certificate"))
		if err != nil {
			return nil, fmt.Errorf("read a certificate of the service: %w", err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("read a certificate of the service: %w", err)
		}
		shown = append(shown, certificate)
	}
	return shown, nil
}

// signedByService returns what a signature of the service covers of an element, by one of these certificates. Nothing
// outside of that may be believed.
func (s *appSAML) signedByService(e *etree.Element, by []*x509.Certificate) (*etree.Element, error) {
	if e == nil {
		return nil, errors.New("there is nothing that could be signed")
	}
	for _, certificate := range by {
		checks := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{certificate}})
		checks.Clock = dsig.NewFakeClockAt(s.a.w.Clock.Now())
		if covered, err := checks.Validate(e); err == nil {
			return covered, nil
		}
	}
	return nil, errors.New("the service did not sign it")
}

// service is what the service calls itself to an app that speaks SAML.
func (s *appSAML) service() string { return s.a.atService(s.a.samlPath(apps.SAMLMetaPath)) }

// samlPath is the path one of SAML's addresses has for this app: a company's app is given its own, with its client id
// at the end, and the product's own apps share the plain ones.
func (a *App) samlPath(path string) string {
	if a.Company == nil {
		return path
	}
	return path + "/" + a.known.Load().id
}

// byAnswer lets in whom a signed answer names. It must be for this app, for the request of this browser, and of now.
func (s *appSAML) byAnswer(r *http.Request) (*appSession, string, error) {
	if err := r.ParseForm(); err != nil {
		return nil, "", fmt.Errorf("read a form: %w", err)
	}
	began, err := s.a.site.startedHere(r, r.PostForm.Get("RelayState"))
	if err != nil {
		return nil, "", err
	}
	certificates, err := s.shownNow(r.Context())
	if err != nil {
		return nil, "", err
	}
	in, err := s.reads(r.PostForm.Get("SAMLResponse"), began.request, certificates)
	return in, began.back, err
}

// reads checks an answer to a request of this id, and returns whom it lets in. An assertion is good once.
func (s *appSAML) reads(field, request string, certificates []*x509.Certificate) (*appSession, error) {
	top, err := samlTop(field)
	if err != nil {
		return nil, err
	}
	answer, err := s.signedByService(top, certificates)
	if err != nil {
		return nil, fmt.Errorf("check an answer: %w", err)
	}
	if answer.Tag != "Response" || samlWord(samlAt(answer, "Status", "StatusCode"), "Value") != samlSuccess {
		return nil, errors.New("the answer lets nobody in")
	}
	assertion, err := s.signedByService(samlAt(top, "Assertion"), certificates)
	if err != nil {
		return nil, fmt.Errorf("check an assertion: %w", err)
	}
	now, here := s.a.w.Clock.Now(), s.a.Server.URL+appBack
	confirmed := samlAt(assertion, "Subject", "SubjectConfirmation", "SubjectConfirmationData")
	conditions := samlAt(assertion, "Conditions")
	switch {
	case samlText(answer, "Issuer") != s.service() || samlText(assertion, "Issuer") != s.service():
		return nil, errors.New("the answer is from somebody else")
	case samlWord(answer, "Destination") != here || samlWord(confirmed, "Recipient") != here:
		return nil, errors.New("the answer is for another address")
	case samlWord(answer, "InResponseTo") != request || samlWord(confirmed, "InResponseTo") != request:
		return nil, errors.New("the answer is to another request")
	case samlText(conditions, "AudienceRestriction", "Audience") != s.entity():
		return nil, errors.New("the answer is for another app")
	case now.Before(samlTime(conditions, "NotBefore")) || !now.Before(samlTime(conditions, "NotOnOrAfter")) ||
		!now.Before(samlTime(confirmed, "NotOnOrAfter")):
		return nil, errors.New("the answer is not of now")
	case !s.a.site.takes(samlWord(assertion, "ID")):
		return nil, errors.New("the answer came before")
	}
	return samlSession(assertion)
}

// samlSession is whom an assertion lets in, and for how long.
func samlSession(assertion *etree.Element) (*appSession, error) {
	said := map[string]any{}
	for _, attribute := range samlAll(samlAt(assertion, "AttributeStatement"), "Attribute") {
		var values []string
		for _, value := range samlAll(attribute, "AttributeValue") {
			values = append(values, value.Text())
		}
		said[samlWord(attribute, "Name")] = values
	}
	only := func(name string) string {
		if values, _ := said[name].([]string); len(values) == 1 {
			return values[0]
		}
		return ""
	}
	name, statement := samlAt(assertion, "Subject", "NameID"), samlAt(assertion, "AuthnStatement")
	in := &appSession{
		who:    appShown{User: samlText(name), Name: only("name"), Address: only("email"), Role: only("app_role")},
		id:     samlWord(statement, "SessionIndex"),
		until:  samlTime(statement, "SessionNotOnOrAfter"),
		format: samlWord(name, "Format"),
		said:   said,
	}
	if in.who.User == "" || in.id == "" || in.until.IsZero() {
		return nil, errors.New("the assertion does not say who, in which session or until when")
	}
	return in, nil
}

// noticeIn reads the signed word that a session ended.
func (s *appSAML) noticeIn(r *http.Request) (appNotice, error) {
	top, err := samlTop(r.PostForm.Get("SAMLRequest"))
	if err != nil {
		return appNotice{}, err
	}
	asks, err := s.everSigned(r.Context(), top)
	if err != nil {
		return appNotice{}, err
	}
	return s.noticeOf(asks)
}

// noticeOf reads a sign-out that the service signed.
func (s *appSAML) noticeOf(asks *etree.Element) (appNotice, error) {
	notice := appNotice{
		Notice: Notice{Session: samlText(asks, "SessionIndex"), User: samlText(asks, "NameID")},
		id:     samlWord(asks, "ID"), made: samlTime(asks, "IssueInstant"), until: samlTime(asks, "NotOnOrAfter"),
	}
	switch {
	case asks.Tag != "LogoutRequest" || samlText(asks, "Issuer") != s.service():
		return appNotice{}, errors.New("it is no sign-out of the service's")
	case samlWord(asks, "Destination") != s.a.Server.URL+appSignedOut:
		return appNotice{}, errors.New("it is for another app")
	case notice.Session == "" || notice.User == "" || notice.id == "":
		return appNotice{}, errors.New("it does not say whose session, which or under what id")
	case notice.made.IsZero() || !notice.made.Before(notice.until):
		return appNotice{}, errors.New("it does not say until when it is good")
	}
	return notice, nil
}

// everSigned is signedByService with every certificate the service has shown so far, as a notice may be read long after
// the key it was signed with was changed.
func (s *appSAML) everSigned(ctx context.Context, e *etree.Element) (*etree.Element, error) {
	if _, err := s.shownNow(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	seen := slices.Clone(s.seen)
	s.mu.Unlock()
	return s.signedByService(e, seen)
}

// hasLeft takes the browser of somebody who signed out of the app, with the service's answer to that.
func (s *appSAML) hasLeft(w http.ResponseWriter, r *http.Request) error {
	began, err := s.a.site.startedHere(r, r.PostForm.Get("RelayState"))
	if err != nil {
		return err
	}
	top, err := samlTop(r.PostForm.Get("SAMLResponse"))
	if err != nil {
		return err
	}
	answer, err := s.everSigned(r.Context(), top)
	if err != nil {
		return err
	}
	if answer.Tag != "LogoutResponse" || samlWord(answer, "InResponseTo") != began.request ||
		samlWord(samlAt(answer, "Status", "StatusCode"), "Value") != samlSuccess {
		return errors.New("the service did not sign them out")
	}
	http.Redirect(w, r, appLeft, http.StatusFound)
	return nil
}
