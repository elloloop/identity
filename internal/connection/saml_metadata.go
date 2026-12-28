package connection

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
)

// maxMetadataBytes is the longest SAML metadata that is taken: one provider's is a few kilobytes, and a federation's
// list of thousands is not one provider's.
const maxMetadataBytes = 1 << 20

const (
	// maxEntityIDLength is the longest name a provider may have, as SAML sets it.
	maxEntityIDLength = 1024
	// maxCertificates is how many certificates one provider may sign with. An answer that does not say which signed it
	// is checked against each.
	maxCertificates = 16
	// minRSABits is the shortest RSA key that is taken.
	minRSABits = 2048
)

// metadataSpace is the namespace of SAML metadata.
const metadataSpace = "urn:oasis:names:tc:SAML:2.0:metadata"

// byteOrderMark is what some providers' files begin with. It says only that the file is UTF-8.
const byteOrderMark = "\uFEFF"

// samlProvider is what a provider's metadata says. PageURL is its sign-in page. Certificates are all it signs with,
// so an old one and its successor hold side by side.
type samlProvider struct {
	EntityID     string
	PageURL      string
	Certificates []*x509.Certificate
}

// readMetadata reads a provider's SAML metadata and refuses what a sign-in could not use.
//
// A signature on the metadata itself is not asked for: it came from an owner's own hands, or over https from the
// address they gave.
func readMetadata(xml string) (samlProvider, error) {
	doc := []byte(strings.TrimPrefix(xml, byteOrderMark))
	if err := safeXML(doc, maxMetadataBytes); err != nil {
		return samlProvider{}, refuseXML(err)
	}
	role, name, err := oneProvider(doc)
	if err != nil {
		return samlProvider{}, err
	}
	// The name stands before a person's in the value of their account, with a space between the two.
	if name == "" || strings.ContainsFunc(name, unicode.IsSpace) || utf8.RuneCountInString(name) > maxEntityIDLength {
		return samlProvider{}, refuseMetadata("The metadata gives the provider no entity ID that can be used.")
	}
	if role.WantAuthnRequestsSigned != nil && *role.WantAuthnRequestsSigned {
		return samlProvider{}, refuseMetadata("The provider wants sign-in requests to be signed, and ours are not. Turn that off there.")
	}
	at := slices.IndexFunc(role.SingleSignOnServices, func(e saml.Endpoint) bool { return e.Binding == saml.HTTPRedirectBinding })
	if at < 0 {
		return samlProvider{}, refuseMetadata("The metadata names no sign-in page with the HTTP-Redirect binding.")
	}
	page := role.SingleSignOnServices[at].Location
	if netguard.ValidateHTTPSURL(page, "the sign-in page") != nil {
		return samlProvider{}, refuseMetadata("The provider's sign-in page is no https address.")
	}
	certificates, err := signingCertificates(role.KeyDescriptors)
	if err != nil {
		return samlProvider{}, err
	}
	return samlProvider{EntityID: name, PageURL: page, Certificates: certificates}, nil
}

// oneProvider returns the one provider in metadata and its entity id. A list with several is refused, as nobody said
// which.
func oneProvider(doc []byte) (role saml.IDPSSODescriptor, entityID string, err error) {
	root, err := rootOf(doc)
	if err != nil {
		return saml.IDPSSODescriptor{}, "", refuseXML(err)
	}
	providers := 0
	for _, el := range elementsOf(root) {
		if isNamed(el, metadataSpace, "IDPSSODescriptor") {
			providers++
		}
	}
	if providers == 0 {
		return saml.IDPSSODescriptor{}, "", refuseMetadata("The metadata describes no identity provider. Copy the provider's, not this service's.")
	}
	if providers > 1 {
		return saml.IDPSSODescriptor{}, "", refuseMetadata("The metadata describes several identity providers. Give the metadata of one.")
	}
	entity, err := samlsp.ParseMetadata(doc)
	if err != nil || len(entity.IDPSSODescriptors) != 1 {
		return saml.IDPSSODescriptor{}, "", refuseMetadata("The metadata is not SAML metadata that can be read.")
	}
	return entity.IDPSSODescriptors[0], entity.EntityID, nil
}

// signingCertificates are the certificates a provider signs with, each once: those whose key is for signing, and those
// whose use it does not name. One that has ended is among them: whether it is still good is asked when an answer comes.
func signingCertificates(keys []saml.KeyDescriptor) ([]*x509.Certificate, error) {
	var strong []*x509.Certificate
	found := false
	for _, key := range keys {
		if key.Use != "" && key.Use != "signing" {
			continue
		}
		for _, written := range key.KeyInfo.X509Data.X509Certificates {
			certificate, err := readCertificate(written.Data)
			if err != nil {
				return nil, refuseMetadata("A certificate in the metadata cannot be read.")
			}
			found = true
			if isStrongKey(certificate.PublicKey) && !slices.ContainsFunc(strong, certificate.Equal) {
				strong = append(strong, certificate)
			}
		}
	}
	switch {
	case !found:
		return nil, refuseMetadata("The metadata holds no certificate that the provider signs with.")
	case len(strong) == 0:
		return nil, refuseMetadata("The provider's certificate has too weak a key. It takes RSA with 2048 bits or more, or ECDSA.")
	case len(strong) > maxCertificates:
		return nil, refuseMetadata("The metadata holds more certificates than one provider signs with.")
	}
	return strong, nil
}

// readCertificate reads a certificate as SAML metadata holds it: base64, broken into lines as its writer likes.
func readCertificate(text string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(withoutBlanks(text))
	if err != nil {
		return nil, fmt.Errorf("decoding a certificate: %w", err)
	}
	return x509.ParseCertificate(der)
}

// isStrongKey says whether a signature made with a key counts: RSA of 2048 bits or more, and ECDSA.
func isStrongKey(key any) bool {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= minRSABits
	case *ecdsa.PublicKey:
		return true
	default:
		return false
	}
}

// refuseMetadata is the refusal of metadata a sign-in could not use. The sentence says what is wrong with it, and
// repeats nothing of it.
func refuseMetadata(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionMetadataInvalid, say)
}

// refuseXML is refuseMetadata for a document that safeXML does not let through.
func refuseXML(err error) error {
	switch {
	case errors.Is(err, errXMLTooLong), errors.Is(err, errXMLTooMany):
		return refuseMetadata("The metadata is larger than one provider's can be. Give the metadata of one.")
	case errors.Is(err, errXMLDirective), errors.Is(err, errXMLInstruction):
		return refuseMetadata("The metadata holds a document type or an instruction for a reader. Take that out.")
	case errors.Is(err, errXMLEncoding):
		return refuseMetadata("The metadata is not written in UTF-8.")
	default:
		return refuseMetadata("The metadata is not XML that can be read.")
	}
}

// fetchMetadata reads a provider's metadata from the address a company gave. deps.HTTP refuses addresses inside the
// host's own network when it connects, and follows no redirect.
//
// Its errors name neither the address nor anything that came back.
func (s *Service) fetchMetadata(ctx context.Context, address string) (string, error) {
	if err := netguard.ValidateHTTPSURL(address, "the address of the metadata"); err != nil {
		return "", errors.New("the address of the metadata cannot be asked")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return "", errors.New("the address of the metadata cannot be asked")
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml;q=0.9, text/xml;q=0.8")
	req.Header.Set("User-Agent", "") // An empty one is not sent. Go would name itself.
	resp, err := s.deps.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("asking for a provider's metadata: %w", withoutAddress(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("asking for a provider's metadata: the answer is status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return "", fmt.Errorf("reading a provider's metadata: %w", withoutAddress(err))
	}
	if len(body) > maxMetadataBytes {
		return "", errors.New("reading a provider's metadata: it is longer than one provider's can be")
	}
	return string(body), nil
}

// withoutAddress is what went wrong while an address was asked, in words that do not name it, as those of the network
// do.
func withoutAddress(err error) error {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, netguard.ErrBlocked} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return errors.New("no whole answer came")
}

// goodCertificates are those that hold at a moment, in the order they came in.
func goodCertificates(all []*x509.Certificate, nowMs int64) []*x509.Certificate {
	var good []*x509.Certificate
	for _, c := range all {
		if c.NotBefore.UnixMilli() <= nowMs && nowMs < c.NotAfter.UnixMilli() {
			good = append(good, c)
		}
	}
	return good
}

// certificatesEndAtMs is when the last certificate of a provider ends: from then on no answer of its can be right. It
// is 0 where there is none.
func certificatesEndAtMs(all []*x509.Certificate) int64 {
	var end int64
	for _, c := range all {
		end = max(end, c.NotAfter.UnixMilli())
	}
	return end
}
