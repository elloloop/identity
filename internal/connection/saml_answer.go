package connection

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// How a SAML answer is checked.
//
// The library (github.com/crewjam/saml, over goxmldsig) checks the signature and reads the assertion. Around it stand
// two checks of our own. checkAnswerShape comes first and lets through only a document that can be read in one way:
// every known way to slip an unsigned assertion past a signature check needs a second assertion, a second element
// with the same id, a signature in an unusual place, or a document type. checkAssertion comes last and asks for
// everything the protocol lets a provider leave out, by this server's own clock.
//
// Each of the three stands on its own. None may be taken out because another would refuse the same answer.

// maxAnswerBytes is the longest SAML answer that is taken, before base64.
const maxAnswerBytes = 512 << 10

// maxAnswerText is the longest text an answer of maxAnswerBytes becomes: four characters for three bytes, and a line
// break of two characters after each 64 of them and at the end.
const (
	maxAnswerLetters = (maxAnswerBytes + 2) / 3 * 4
	maxAnswerText    = maxAnswerLetters + (maxAnswerLetters/64+1)*2
)

// clockSkewMs is how far a provider's clock may be from this server's.
const clockSkewMs = 60_000

// maxNameIDLength is the longest lasting name a provider may have for a person, as SAML sets it.
const maxNameIDLength = 256

// The namespaces of SAML's messages and of its assertions.
const (
	protocolSpace  = "urn:oasis:names:tc:SAML:2.0:protocol"
	assertionSpace = "urn:oasis:names:tc:SAML:2.0:assertion"
)

// bearer is the confirmation that says: whoever brings this assertion is the person in it. It is the only one a browser
// can bring.
const bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // A name of the protocol, and no secret.

// The names under which providers send what is read of a person, in small letters: the short ones, the claim addresses
// and the object ids. The claim called just "name" is not among those for a name, as it holds a sign-in name.
var (
	addressAttributes = []string{
		"email", "mail", "emailaddress",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3",
	}
	nameAttributes = []string{
		"displayname", "name",
		"http://schemas.microsoft.com/identity/claims/displayname", "urn:oid:2.16.840.1.113730.3.1.241",
	}
	givenNameAttributes = []string{
		"givenname", "firstname", "given_name", "first_name",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "urn:oid:2.5.4.42",
	}
	familyNameAttributes = []string{
		"surname", "lastname", "sn", "familyname", "family_name", "last_name",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "urn:oid:2.5.4.4",
	}
)

// Microsoft's words for the ways it asked with. One of them names two factors.
const (
	methodsAttribute    = "http://schemas.microsoft.com/claims/authnmethodsreferences"
	multipleMethodsUsed = "http://schemas.microsoft.com/claims/multipleauthn"
)

// twoFactorContexts are the context classes that name two factors: those of SAML 2.0, where a phone or a smartcard is
// held and a code or a key is known, the research federations' profile, and Microsoft's.
var twoFactorContexts = []string{
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI",
	"https://refeds.org/profile/mfa",
	multipleMethodsUsed,
}

// answerError is why an answer is refused: what the caller is told, and in one word which check failed, for the log.
// Nothing of the answer is in either.
type answerError struct {
	refused error
	check   string
}

func (e *answerError) Error() string { return e.refused.Error() }
func (e *answerError) Unwrap() error { return e.refused }

// invalidAnswer is the refusal of an answer that is not one of the provider's to this company.
func invalidAnswer(check string) error {
	return &answerError{check: check, refused: identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid,
		"The answer from the company's page could not be used. Begin again.")}
}

// unaskedAnswer is the refusal of an answer nobody asked for, or that an earlier attempt did.
func unaskedAnswer(check string) error {
	return &answerError{check: check, refused: identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked,
		"This answer belongs to another sign-in. Begin again.")}
}

// expiredAnswer is the refusal of an answer that does not hold at this moment.
func expiredAnswer(check string) error {
	return &answerError{check: check, refused: identity.Refuse(connect.CodeUnauthenticated, refusal.ConnectionAnswerExpired,
		"The answer from the company's page is too old. Begin again.")}
}

// declinedAnswer is the refusal where the provider itself says no.
func declinedAnswer(check string) error {
	return &answerError{check: check, refused: identity.Refuse(connect.CodePermissionDenied, refusal.ConnectionDeclined,
		"The sign-in was stopped at the company's page.")}
}

// noAddressIn is the refusal of an answer that names no one address.
func noAddressIn(check string) error { return &answerError{check: check, refused: refuseAddress()} }

// samlWant is what an answer must say to be the one that was asked for.
type samlWant struct {
	RequestID string
	Provider  string
	EntityID  string
	ReturnTo  string
	NowMs     int64
}

// assertion is what a verified answer says, read out of the element the signature covers and nothing else. A time that
// the answer does not have is 0. The names in Attributes are in small letters.
type assertion struct {
	Destination   string
	InResponseTo  string
	Issuer        string
	NameID        string
	NameIDFormat  string
	NotBeforeMs   int64
	EndsAtMs      int64
	Audiences     [][]string
	Confirmations []confirmation
	ContextClass  string
	Attributes    map[string][]string
}

// confirmation is one SubjectConfirmation of an assertion.
type confirmation struct {
	Method       string
	Recipient    string
	InResponseTo string
	NotBeforeMs  int64
	EndsAtMs     int64
}

// answerSAML reads what a SAML provider's page sent back.
//
// A connection is broken when none of the provider's certificates holds any more. The metadata this server keeps says
// so, and nothing in an answer does, so nobody outside can make a connection look broken.
func (s *Service) answerSAML(ctx context.Context, conn opened, attemptID string, ch challenge, response string) (said, error) {
	origin, err := s.deps.Origins.Of(ctx)
	if err != nil {
		return said{}, fmt.Errorf("reading at which address the project's pages are: %w", err)
	}
	p, err := metadataInUse(*conn.settings.SAML)
	if err != nil {
		return said{}, err
	}
	now := s.now()
	p.Certificates = goodCertificates(p.Certificates, now)
	if len(p.Certificates) == 0 {
		s.broke(ctx, conn.SignInConnection, whyCertificate, false)
		return said{}, refuseBroken()
	}
	who, err := readSAML(response, p, samlWant{
		RequestID: ch.RequestID,
		Provider:  p.EntityID,
		EntityID:  entityID(origin, conn.TenantID),
		ReturnTo:  returnAddress(origin, conn.TenantID),
		NowMs:     now,
	})
	var failed *answerError
	var refused *identity.Refusal
	if errors.As(err, &failed) && errors.As(err, &refused) {
		s.logOf(ctx, conn.SignInConnection).Info("connection_answer_refused",
			zap.String("attempt_id", attemptID), zap.String("reason", string(refused.Reason)), zap.String("check", failed.check))
		return said{}, refused
	}
	return who, err
}

// readSAML takes an answer through every check, in the order they build on each other.
func readSAML(response string, p samlProvider, want samlWant) (said, error) {
	doc, err := decodeAnswer(response)
	if err != nil {
		return said{}, err
	}
	if err := checkAnswerShape(doc); err != nil {
		return said{}, err
	}
	a, err := verifyAnswer(doc, p, want)
	if err != nil {
		return said{}, err
	}
	if err := checkAssertion(a, want); err != nil {
		return said{}, err
	}
	return readWho(a)
}

// decodeAnswer decodes the text a browser carried: standard base64, with the line breaks some providers put in.
func decodeAnswer(response string) ([]byte, error) {
	if len(response) > maxAnswerText {
		return nil, invalidAnswer("too_long")
	}
	doc, err := base64.StdEncoding.Strict().DecodeString(response)
	if err != nil {
		return nil, invalidAnswer("base64")
	}
	if len(doc) == 0 {
		return nil, invalidAnswer("empty")
	}
	if len(doc) > maxAnswerBytes {
		return nil, invalidAnswer("too_long")
	}
	return doc, nil
}

// checkAnswerShape lets through only an answer that can be read in one way: one assertion at most, every id once, and
// each signature where it belongs, over the element it stands in and in the one usual form.
//
// An answer with no assertion passes with or without a signature, as one that says no has none: verifyAnswer has
// nothing to give back from it.
func checkAnswerShape(doc []byte) error {
	if err := safeXML(doc, maxAnswerBytes); err != nil {
		return invalidAnswer(xmlCheck(err))
	}
	root, err := rootOf(doc)
	if err != nil {
		return invalidAnswer(xmlCheck(err))
	}
	if !isNamed(root, protocolSpace, "Response") {
		return invalidAnswer("no_response")
	}
	all := elementsOf(root)
	if check := idFault(all); check != "" {
		return invalidAnswer(check)
	}
	one, check := onlyAssertion(root, all)
	if check != "" {
		return invalidAnswer(check)
	}
	signatures, check := signaturesOf(root, one, all)
	if check != "" {
		return invalidAnswer(check)
	}
	if one != nil && len(signatures) == 0 {
		return invalidAnswer("unsigned")
	}
	for _, signature := range signatures {
		if check := signatureFault(signature); check != "" {
			return invalidAnswer(check)
		}
	}
	return nil
}

// xmlCheck is the word for the log where XML is refused.
func xmlCheck(err error) string {
	var why xmlError
	if errors.As(err, &why) {
		return "xml_" + string(why)
	}
	return "xml"
}

// xmlID is what an id in XML may look like, without the letters no provider uses in one.
var xmlID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]*$`)

// idFault says in one word what is wrong with the ids of a document, or nothing. Whatever an attribute is called that
// some reader could take for an id (ID, Id, id) counts as one, so no two readers can find two elements under one.
func idFault(all []*etree.Element) string {
	seen := map[string]bool{}
	for _, el := range all {
		for _, a := range el.Attr {
			if a.Space == "xmlns" || !strings.EqualFold(a.Key, "id") {
				continue
			}
			if !xmlID.MatchString(a.Value) {
				return "id_form"
			}
			if seen[a.Value] {
				return "id_twice"
			}
			seen[a.Value] = true
		}
	}
	return ""
}

// onlyAssertion returns the one assertion of an answer, a child of its root, or nil where there is none. Otherwise it
// says in one word what is wrong. Nothing in an answer may be encrypted, as no provider was ever given a key.
func onlyAssertion(root *etree.Element, all []*etree.Element) (one *etree.Element, check string) {
	for _, el := range all {
		switch el.Tag {
		case "EncryptedAssertion", "EncryptedID", "EncryptedAttribute", "EncryptedData":
			return nil, "encrypted"
		case "Assertion":
			if one != nil {
				return nil, "two_assertions"
			}
			if el.Parent() != root || !isNamed(el, assertionSpace, "Assertion") {
				return nil, "assertion_place"
			}
			one = el
		}
	}
	return one, ""
}

// signaturesOf returns the signatures of an answer: at most one that is a child of its root, and one that is a child of
// its assertion. Otherwise it says in one word what is wrong.
func signaturesOf(root, one *etree.Element, all []*etree.Element) (signatures []*etree.Element, check string) {
	signed := map[*etree.Element]bool{}
	for _, el := range all {
		if el.Tag != dsig.SignatureTag {
			continue
		}
		over := el.Parent()
		if over == nil || (over != root && over != one) || signed[over] || !isNamed(el, dsig.Namespace, dsig.SignatureTag) {
			return nil, "signature_place"
		}
		signed[over] = true
		signatures = append(signatures, el)
	}
	return signatures, ""
}

// verifyAnswer checks the signature of an answer against the provider's own certificates and reads the assertion it
// covers.
//
// An answer that is not signed itself, around a signed assertion, gives only its Destination and InResponseTo, which
// checkAssertion compares. A status that says no need not be signed: it opens nothing.
//
// The library allows a clock three minutes. That stays as it comes, as checkAssertion allows less.
func verifyAnswer(doc []byte, p samlProvider, want samlWant) (assertion, error) {
	back, err := url.Parse(want.ReturnTo)
	if err != nil {
		return assertion{}, errors.New("the address answers come back to cannot be read")
	}
	reader := saml.ServiceProvider{
		EntityID:             want.EntityID,
		AcsURL:               *back,
		IDPMetadata:          descriptorOf(p),
		Clock:                dsig.NewFakeClockAt(time.UnixMilli(want.NowMs)),
		RejectSHA1Signatures: true,
		SignatureVerifier:    samlSigner{trusted: p.Certificates},
	}
	covered, err := reader.ParseXMLResponse(doc, []string{want.RequestID}, *back)
	if err != nil {
		return assertion{}, libraryFault(err)
	}
	root, err := rootOf(doc)
	if err != nil {
		return assertion{}, invalidAnswer(xmlCheck(err))
	}
	// The library gives back no assertion where the status is another than success.
	a := assertionOf(covered)
	a.Destination = attributeOf(root, "Destination")
	a.InResponseTo = attributeOf(root, "InResponseTo")
	return a, nil
}

// descriptorOf is a provider as the library takes it: its name, and the certificates that count at this moment.
func descriptorOf(p samlProvider) *saml.EntityDescriptor {
	keys := make([]saml.KeyDescriptor, 0, len(p.Certificates))
	for _, c := range p.Certificates {
		keys = append(keys, signingKey(c))
	}
	return &saml.EntityDescriptor{
		EntityID: p.EntityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: keys}},
		}},
	}
}

// signingKey is a certificate that signs, as metadata holds it.
func signingKey(c *x509.Certificate) saml.KeyDescriptor {
	return saml.KeyDescriptor{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
		X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(c.Raw)}},
	}}}
}

// libraryChecks says which check failed for each thing the library refuses an answer for, and how the caller is told.
// Where an error is several of them, the first here counts.
var libraryChecks = []struct {
	is     error
	check  string
	refuse func(check string) error
}{
	{errOtherSigner, "signer", invalidAnswer},
	{saml.ErrInvalidSignature, "signature", invalidAnswer},
	{saml.ErrRequestIDMismatch, "request", unaskedAnswer},
	{saml.ErrDestinationMismatch, "destination", invalidAnswer},
	{saml.ErrIssuerMismatch, "issuer", invalidAnswer},
	{saml.ErrAudienceMismatch, "audience", invalidAnswer},
	{saml.ErrExpired, "expired", expiredAnswer},
	{saml.ErrNotYetValid, "not_yet", expiredAnswer},
	{saml.ErrMissingElement, "missing", invalidAnswer},
}

// libraryFault turns the library's refusal into ours. Its own words may repeat what the answer says, so they go nowhere.
func libraryFault(err error) error {
	var no saml.ErrBadStatus
	if errors.As(err, &no) {
		return declinedAnswer(statusCheck(no))
	}
	for _, known := range libraryChecks {
		if errors.Is(err, known.is) {
			return known.refuse(known.check)
		}
	}
	return invalidAnswer("unread")
}

// statusChecks are the words for the log for the second half of a status, which says why a provider says no.
var statusChecks = map[string]string{
	saml.StatusAuthnFailed:         "status_authentication_failed",
	saml.StatusInvalidNameIDPolicy: "status_name_policy",
	saml.StatusNoAuthnContext:      "status_no_context",
	saml.StatusNoAvailableIDP:      "status_no_provider",
	saml.StatusNoPassive:           "status_no_passive",
	saml.StatusNoSupportedIDP:      "status_no_provider",
	saml.StatusRequestDenied:       "status_request_denied",
	saml.StatusRequestUnsupported:  "status_request_unsupported",
	saml.StatusUnknownPrincipal:    "status_unknown_principal",
	saml.StatusUnsupportedBinding:  "status_binding",
}

// statusCheck is the word for the log where a provider says no. One this file does not know is not repeated, as anybody
// could have written it.
func statusCheck(no saml.ErrBadStatus) string {
	if no.SubStatus == "" {
		return "status"
	}
	if check, known := statusChecks[no.SubStatus]; known {
		return check
	}
	return "status_other"
}

// assertionOf copies what is used out of the element the signature covers. Text is all the text of an element, also
// where a comment stands in the middle of it.
func assertionOf(covered *saml.Assertion) assertion {
	a := assertion{Issuer: covered.Issuer.Value, Attributes: map[string][]string{}}
	if covered.Subject != nil {
		if name := covered.Subject.NameID; name != nil {
			a.NameID, a.NameIDFormat = name.Value, name.Format
		}
		for _, c := range covered.Subject.SubjectConfirmations {
			a.Confirmations = append(a.Confirmations, confirmationOf(c))
		}
	}
	if conditions := covered.Conditions; conditions != nil {
		a.NotBeforeMs, a.EndsAtMs = millis(conditions.NotBefore), millis(conditions.NotOnOrAfter)
		for _, restriction := range conditions.AudienceRestrictions {
			var allowed []string
			for _, audience := range restriction.AllAudiences() {
				allowed = append(allowed, audience.Value)
			}
			a.Audiences = append(a.Audiences, allowed)
		}
	}
	for _, statement := range covered.AuthnStatements {
		if class := statement.AuthnContext.AuthnContextClassRef; class != nil && a.ContextClass == "" {
			a.ContextClass = strings.TrimSpace(class.Value)
		}
	}
	for _, statement := range covered.AttributeStatements {
		for _, attribute := range statement.Attributes {
			name := strings.ToLower(attribute.Name)
			for _, value := range attribute.Values {
				if !value.Nil {
					a.Attributes[name] = append(a.Attributes[name], value.Value)
				}
			}
		}
	}
	return a
}

// confirmationOf copies one confirmation.
func confirmationOf(c saml.SubjectConfirmation) confirmation {
	data := c.SubjectConfirmationData
	if data == nil {
		return confirmation{Method: c.Method}
	}
	return confirmation{
		Method: c.Method, Recipient: data.Recipient, InResponseTo: data.InResponseTo,
		NotBeforeMs: millis(data.NotBefore), EndsAtMs: millis(data.NotOnOrAfter),
	}
}

// millis is a moment of an answer, and 0 for one it does not have.
func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// checkAssertion asks an answer, letter by letter, whether it is the one that was asked for. What the protocol lets a
// provider leave out is asked for here.
func checkAssertion(a assertion, want samlWant) error {
	if a.Issuer != want.Provider {
		return invalidAnswer("issuer")
	}
	if a.Destination != "" && a.Destination != want.ReturnTo {
		return invalidAnswer("destination")
	}
	if want.RequestID == "" || a.InResponseTo != want.RequestID {
		return unaskedAnswer("request")
	}
	if !isFor(a.Audiences, want.EntityID) {
		return invalidAnswer("audience")
	}
	if err := checkMoment(a.NotBeforeMs, a.EndsAtMs, want.NowMs); err != nil {
		return err
	}
	return checkConfirmations(a.Confirmations, want)
}

// isFor says whether an assertion is made for this company: there is a restriction, and each one names it.
func isFor(audiences [][]string, entityID string) bool {
	for _, allowed := range audiences {
		if !slices.Contains(allowed, entityID) {
			return false
		}
	}
	return len(audiences) > 0
}

// checkMoment asks whether something that begins and ends holds now, with the clocks' allowance on both sides. It must
// have an end. How far away that is does not matter: the attempt it answers ends long before.
func checkMoment(notBeforeMs, endsAtMs, nowMs int64) error {
	switch {
	case endsAtMs == 0:
		return expiredAnswer("no_end")
	case nowMs < notBeforeMs-clockSkewMs:
		return expiredAnswer("not_yet")
	case nowMs >= endsAtMs+clockSkewMs:
		return expiredAnswer("expired")
	}
	return nil
}

// checkConfirmations asks for one bearer confirmation that holds everything. Those of other methods are passed over,
// and where no bearer one holds, the first says why.
func checkConfirmations(all []confirmation, want samlWant) error {
	var first error
	for _, c := range all {
		if c.Method != bearer {
			continue
		}
		err := checkBearer(c, want)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		return invalidAnswer("no_bearer")
	}
	return first
}

// checkBearer asks whether one bearer confirmation is for this request and this address, now. The protocol gives such a
// one no beginning.
func checkBearer(c confirmation, want samlWant) error {
	if c.Recipient != want.ReturnTo {
		return invalidAnswer("recipient")
	}
	if want.RequestID == "" || c.InResponseTo != want.RequestID {
		return unaskedAnswer("bearer_request")
	}
	if c.NotBeforeMs != 0 {
		return expiredAnswer("bearer_begins")
	}
	return checkMoment(0, c.EndsAtMs, want.NowMs)
}

// readWho reads who a verified answer is about.
func readWho(a assertion) (said, error) {
	address, err := samlAddress(a)
	if err != nil {
		return said{}, err
	}
	subject := lastingName(a)
	if utf8.RuneCountInString(subject) > maxNameIDLength {
		return said{}, invalidAnswer("name_long")
	}
	return said{
		Issuer: a.Issuer, Subject: subject, Address: address, TwoSteps: samlTwoSteps(a),
		Profile: profileOf(firstText(a, nameAttributes), firstText(a, givenNameAttributes), firstText(a, familyNameAttributes)),
	}, nil
}

// lastingName is the provider's name for the person where it stays theirs. It is empty for a transient name, which is
// another each time, and for an address, which the company may give to somebody else.
func lastingName(a assertion) string {
	if strings.TrimSpace(a.NameID) == "" {
		return ""
	}
	if a.NameIDFormat == string(saml.PersistentNameIDFormat) || (isUnspecified(a.NameIDFormat) && !strings.Contains(a.NameID, "@")) {
		return a.NameID
	}
	return ""
}

// isUnspecified says whether a provider does not say what form its name for a person has.
func isUnspecified(format string) bool {
	return format == "" || format == string(saml.UnspecifiedNameIDFormat)
}

// firstText is the first value that is not blank among attributes that mean the same.
func firstText(a assertion, names []string) string {
	for _, name := range names {
		for _, value := range a.Attributes[name] {
			if text := strings.TrimSpace(value); text != "" {
				return text
			}
		}
	}
	return ""
}

// samlAddress is the one address an answer names: in an attribute for it, or else as the name of the person. Two that
// differ are refused, as nobody can say which of them the company means.
func samlAddress(a assertion) (string, error) {
	address := ""
	for _, name := range addressAttributes {
		for _, value := range a.Attributes[name] {
			if strings.TrimSpace(value) == "" {
				continue
			}
			if address != "" && emailaddr.Canonicalize(value) != emailaddr.Canonicalize(address) {
				return "", noAddressIn("two_addresses")
			}
			address = value
		}
	}
	if address != "" {
		return address, nil
	}
	isAddress := a.NameIDFormat == string(saml.EmailAddressNameIDFormat) ||
		(isUnspecified(a.NameIDFormat) && strings.Contains(a.NameID, "@"))
	if isAddress && strings.TrimSpace(a.NameID) != "" {
		return a.NameID, nil
	}
	return "", noAddressIn("no_address")
}

// samlTwoSteps says whether a SAML provider says it asked for two steps. A password, a kept session, "unspecified" and
// anything unknown are one.
func samlTwoSteps(a assertion) bool {
	return slices.Contains(twoFactorContexts, a.ContextClass) ||
		slices.ContainsFunc(a.Attributes[methodsAttribute], func(method string) bool {
			return strings.TrimSpace(method) == multipleMethodsUsed
		})
}
