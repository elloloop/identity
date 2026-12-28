package connection

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// signatureMethods are the ways to sign that are taken, and digestMethods those to make the digest that is signed.
// What is not here is refused, SHA-1 above all: two texts with one digest can be made for it.
var (
	signatureMethods = map[string]bool{
		dsig.RSASHA256SignatureMethod: true, dsig.RSASHA384SignatureMethod: true, dsig.RSASHA512SignatureMethod: true,
		dsig.ECDSASHA256SignatureMethod: true, dsig.ECDSASHA384SignatureMethod: true, dsig.ECDSASHA512SignatureMethod: true,
	}
	digestMethods = map[string]bool{
		"http://www.w3.org/2001/04/xmlenc#sha256":       true,
		"http://www.w3.org/2001/04/xmldsig-more#sha384": true,
		"http://www.w3.org/2001/04/xmlenc#sha512":       true,
	}
)

// canonicalForm is the one form in which signed XML is compared. It leaves out what stands around the element, so an
// assertion keeps its signature inside any answer. It leaves out comments too, so nothing a signature covers may
// depend on one.
const canonicalForm = string(dsig.CanonicalXML10ExclusiveAlgorithmId)

// signatureFault says in one word what is unusual about a signature, or nothing where it has the one form that
// providers use: one reference to the element it stands in, digested without the signature itself and in canonical form.
func signatureFault(signature *etree.Element) string {
	if !holds(signature, dsig.Namespace, dsig.SignedInfoTag, dsig.SignatureValueTag) &&
		!holds(signature, dsig.Namespace, dsig.SignedInfoTag, dsig.SignatureValueTag, dsig.KeyInfoTag) {
		return "signature_form"
	}
	for _, el := range elementsOf(signature) {
		for _, a := range el.Attr {
			// Some readers take an attribute with a prefix for the one without.
			if a.Space != "" && a.Space != "xmlns" {
				return "signature_form"
			}
		}
	}
	info := childOf(signature, dsig.Namespace, dsig.SignedInfoTag)
	if !holds(info, dsig.Namespace, dsig.CanonicalizationMethodTag, dsig.SignatureMethodTag, dsig.ReferenceTag) {
		return "reference"
	}
	if !isCanonicalForm(childOf(info, dsig.Namespace, dsig.CanonicalizationMethodTag)) {
		return "canonical_form"
	}
	if !isMethod(childOf(info, dsig.Namespace, dsig.SignatureMethodTag), signatureMethods) {
		return "signature_method"
	}
	return referenceFault(childOf(info, dsig.Namespace, dsig.ReferenceTag), signature.Parent())
}

// referenceFault says in one word what is unusual about a signature's reference to the element over, or nothing.
func referenceFault(reference, over *etree.Element) string {
	if !holds(reference, dsig.Namespace, dsig.TransformsTag, dsig.DigestMethodTag, dsig.DigestValueTag) {
		return "reference"
	}
	id := attributeOf(over, dsig.DefaultIdAttr)
	if id == "" || attributeOf(reference, dsig.URIAttr) != "#"+id {
		return "reference"
	}
	if !isMethod(childOf(reference, dsig.Namespace, dsig.DigestMethodTag), digestMethods) {
		return "digest_method"
	}
	transforms := childOf(reference, dsig.Namespace, dsig.TransformsTag)
	if !holds(transforms, dsig.Namespace, dsig.TransformTag, dsig.TransformTag) {
		return "transform"
	}
	steps := transforms.ChildElements()
	enveloped := map[string]bool{string(dsig.EnvelopedSignatureAltorithmId): true}
	if !isMethod(steps[0], enveloped) || !isCanonicalForm(steps[1]) {
		return "transform"
	}
	return ""
}

// isMethod says whether an element names one of these methods, with nothing inside it that would change the method.
func isMethod(el *etree.Element, methods map[string]bool) bool {
	return methods[attributeOf(el, dsig.AlgorithmAttr)] && holds(el, dsig.Namespace)
}

// isCanonicalForm says whether an element names the one canonical form. It may list prefixes that are kept although
// nothing seems to use them, as some providers do for the types of their attributes.
func isCanonicalForm(el *etree.Element) bool {
	return attributeOf(el, dsig.AlgorithmAttr) == canonicalForm &&
		(holds(el, canonicalForm) || holds(el, canonicalForm, dsig.InclusiveNamespacesTag))
}

// What is wrong with a signature whose form is right.
var (
	errOtherSigner    = errors.New("the certificate in the signature is none of the provider's")
	errNoSignature    = errors.New("the element carries no signature")
	errSignatureValue = errors.New("the signature is no value of the provider's kind of key")
)

// samlSigner checks each signature of an answer against the certificates of the provider's metadata. The library asks
// it in place of its own check, which takes the value of an ECDSA signature only in another form than the standard
// sets, and which cannot say that an answer was signed by somebody else.
//
// A certificate in the answer is only a hint which of the provider's own signed. It is never trusted for being there.
type samlSigner struct{ trusted []*x509.Certificate }

// VerifySignature checks the signature of an element.
func (v samlSigner) VerifySignature(with *dsig.ValidationContext, el *etree.Element) error {
	_, err := v.VerifySignedElement(with, el)
	return err
}

// VerifySignedElement checks the signature of an element, and returns what it covers.
func (v samlSigner) VerifySignedElement(with *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	signature := childOf(el, dsig.Namespace, dsig.SignatureTag)
	if signature == nil {
		return nil, errNoSignature
	}
	signers := v.namedIn(signature)
	if len(signers) == 0 {
		return nil, errOtherSigner
	}
	faults := make([]error, 0, len(signers))
	for _, signer := range signers {
		covered, err := coveredBy(signer, with, el)
		if err == nil {
			return covered, nil
		}
		faults = append(faults, err)
	}
	return nil, errors.Join(faults...)
}

// namedIn are those of the provider's certificates that may have made a signature: the ones it names, or all where it
// names none.
func (v samlSigner) namedIn(signature *etree.Element) []*x509.Certificate {
	keys := childOf(signature, dsig.Namespace, dsig.KeyInfoTag)
	if keys == nil {
		return v.trusted
	}
	var named []*x509.Certificate
	namesAny := false
	for _, el := range elementsOf(keys) {
		if !isNamed(el, dsig.Namespace, dsig.X509CertificateTag) {
			continue
		}
		namesAny = true
		// One that cannot be read is none of the provider's.
		der, err := base64.StdEncoding.DecodeString(withoutBlanks(wholeText(el)))
		if err != nil {
			continue
		}
		for _, own := range v.trusted {
			if bytes.Equal(own.Raw, der) {
				named = append(named, own)
			}
		}
	}
	if !namesAny {
		return v.trusted
	}
	return named
}

// coveredBy checks the signature of an element against one certificate and no other, and returns what it covers.
func coveredBy(signer *x509.Certificate, with *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	el = el.Copy()
	signature := childOf(el, dsig.Namespace, dsig.SignatureTag)
	value := childOf(signature, dsig.Namespace, dsig.SignatureValueTag)
	if value == nil {
		return nil, errSignatureValue
	}
	signed, err := signatureBytes(signer, wholeText(value))
	if err != nil {
		return nil, err
	}
	value.Child = nil
	value.SetText(base64.StdEncoding.EncodeToString(signed))
	if keys := childOf(signature, dsig.Namespace, dsig.KeyInfoTag); keys != nil {
		signature.RemoveChild(keys)
	}
	alone := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{signer}})
	alone.IdAttribute, alone.Clock = with.IdAttribute, with.Clock
	return alone.Validate(el)
}

// signatureBytes reads the value of a signature as Go's own check takes it. The standard writes an ECDSA signature as
// its two numbers in full length one after the other, and Go reads them as two numbers in ASN.1.
func signatureBytes(signer *x509.Certificate, text string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(withoutBlanks(text))
	if err != nil {
		return nil, errSignatureValue
	}
	key, isECDSA := signer.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA {
		return raw, nil
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	if len(raw) != 2*size {
		return nil, errSignatureValue
	}
	r, s := new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}
