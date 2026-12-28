package connection

import (
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureFault(t *testing.T) {
	t.Parallel()
	theirs := samlTheirs(t)
	method := func(tag, algorithm string, inside ...string) string {
		return samlTag("ds:"+tag, samlAttr("Algorithm", algorithm), inside...)
	}
	var (
		canonicalized = method("CanonicalizationMethod", canonicalForm)
		signs         = method("SignatureMethod", dsig.RSASHA256SignatureMethod)
		digests       = method("DigestMethod", samlSHA256)
		enveloped     = method("Transform", string(dsig.EnvelopedSignatureAltorithmId))
		canonical     = method("Transform", canonicalForm)
		inclusive     = string(dsig.CanonicalXML10RecAlgorithmId)
		kept          = samlTag("ec:InclusiveNamespaces", samlAttr("xmlns:ec", canonicalForm)+samlAttr("PrefixList", "xs"))
	)

	for _, tc := range []struct {
		name     string
		old, now string
		check    string
	}{
		{name: "the usual form"},
		{name: "prefixes that are kept", old: canonical, now: method("Transform", canonicalForm, kept)},
		{name: "prefixes that are kept in what is signed", old: canonicalized, now: method("CanonicalizationMethod", canonicalForm, kept)},

		{name: "an object", old: "</ds:KeyInfo>", now: "</ds:KeyInfo><ds:Object></ds:Object>", check: "signature_form"},
		{name: "two values", old: "<ds:KeyInfo>", now: "<ds:SignatureValue></ds:SignatureValue><ds:KeyInfo>", check: "signature_form"},
		{name: "an attribute with a prefix", old: " URI=", now: " ds:URI=", check: "signature_form"},

		{name: "two references", old: "</ds:Reference>", now: "</ds:Reference><ds:Reference></ds:Reference>", check: "reference"},
		{name: "no method to sign with", old: signs, check: "reference"},
		{name: "a reference to the whole document", old: `"#` + samlAssertedID + `"`, now: `""`, check: "reference"},
		{name: "a reference to nothing", old: ` URI="#` + samlAssertedID + `"`, check: "reference"},
		{name: "a reference to another element", old: `"#` + samlAssertedID + `"`, now: `"#` + samlResponseID + `"`, check: "reference"},
		{name: "a reference to another place", old: `"#`, now: `"https://example.com/#`, check: "reference"},
		{name: "a reference by a path", old: `"#` + samlAssertedID + `"`, now: `"#xpointer(id('` + samlAssertedID + `'))"`, check: "reference"},
		{name: "a reference with no digest", old: digests, check: "reference"},

		{name: "another canonical form", old: canonicalized, now: method("CanonicalizationMethod", inclusive), check: "canonical_form"},
		{
			name: "a canonical form with comments", old: canonicalized,
			now: method("CanonicalizationMethod", canonicalForm+"WithComments"), check: "canonical_form",
		},
		{
			name: "a secret both sides know", old: signs,
			now: method("SignatureMethod", "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"), check: "signature_method",
		},
		{
			name: "a method with something inside", old: signs,
			now:   method("SignatureMethod", dsig.RSASHA256SignatureMethod, "<ds:HMACOutputLength>1</ds:HMACOutputLength>"),
			check: "signature_method",
		},
		{name: "a method with no name", old: signs, now: "<ds:SignatureMethod></ds:SignatureMethod>", check: "signature_method"},
		{
			name: "a digest by MD5", old: digests,
			now: method("DigestMethod", "http://www.w3.org/2001/04/xmldsig-more#md5"), check: "digest_method",
		},

		{name: "no transform", old: enveloped + canonical, check: "transform"},
		{name: "one transform", old: canonical, check: "transform"},
		{name: "three transforms", old: canonical, now: canonical + canonical, check: "transform"},
		{name: "the transforms the other way round", old: enveloped + canonical, now: canonical + enveloped, check: "transform"},
		{name: "another canonical form in a transform", old: canonical, now: method("Transform", inclusive), check: "transform"},
		{name: "prefixes that are kept twice", old: canonical, now: method("Transform", canonicalForm, kept, kept), check: "transform"},
		{
			name: "a transform by a path", old: enveloped, check: "transform",
			now: method("Transform", "http://www.w3.org/TR/1999/REC-xpath-19991116", "<ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath>"),
		},
		{
			name: "a path inside the usual transform", old: enveloped, check: "transform",
			now: method("Transform", string(dsig.EnvelopedSignatureAltorithmId), "<ds:XPath>/</ds:XPath>"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := samlAnswer(t, theirs)
			if tc.old != "" {
				doc = samlSwapped(t, doc, tc.old, tc.now)
			}
			signature := childOf(samlFound(t, samlRead(t, doc), samlAssertedID), dsig.Namespace, dsig.SignatureTag)
			require.NotNil(t, signature)
			assert.Equal(t, tc.check, signatureFault(signature))
		})
	}

	t.Run("no certificate is named", func(t *testing.T) {
		t.Parallel()
		doc := samlSigned(t, samlRight().xml(), samlAssertedID, theirs, func(f *samlForm) { f.named = nil })
		assert.Empty(t, signatureFault(childOf(samlFound(t, samlRead(t, doc), samlAssertedID), dsig.Namespace, dsig.SignatureTag)))
	})

	t.Run("over an element that has no id", func(t *testing.T) {
		t.Parallel()
		doc := samlSwapped(t, samlAnswer(t, theirs), ` ID="`+samlAssertedID+`"`, "")
		doc = samlSwapped(t, doc, `"#`+samlAssertedID+`"`, `"#"`)
		over := childOf(samlRead(t, doc), assertionSpace, "Assertion")
		require.NotNil(t, over)
		assert.Equal(t, "reference", signatureFault(childOf(over, dsig.Namespace, dsig.SignatureTag)))
	})
}

// samlVerified checks the signature of the assertion in an answer as the library asks for it.
func samlVerified(t *testing.T, doc string, trusted ...samlKey) (*etree.Element, error) {
	t.Helper()
	with := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{})
	with.IdAttribute, with.Clock = dsig.DefaultIdAttr, dsig.NewFakeClockAt(time.UnixMilli(samlNow))
	signer := samlSigner{trusted: samlProviderOf(trusted...).Certificates}
	over := samlFound(t, samlRead(t, doc), samlAssertedID)
	covered, err := signer.VerifySignedElement(with, over)
	if alone := signer.VerifySignature(with, over); err == nil {
		assert.NoError(t, alone)
	} else {
		assert.Error(t, alone)
	}
	return covered, err
}

func TestSAMLSigner(t *testing.T) {
	t.Parallel()
	theirs, other := samlTheirs(t), samlOther(t)
	const (
		sha384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
		sha512 = "http://www.w3.org/2001/04/xmlenc#sha512"
	)
	naming := func(keys ...samlKey) func(*samlForm) {
		return func(f *samlForm) { f.named = samlProviderOf(keys...).Certificates }
	}

	for _, tc := range []struct {
		name           string
		by             samlKey
		signs, digests string
	}{
		{"RSA and SHA-256", theirs, dsig.RSASHA256SignatureMethod, samlSHA256},
		{"RSA and SHA-384", theirs, dsig.RSASHA384SignatureMethod, sha384},
		{"RSA and SHA-512", theirs, dsig.RSASHA512SignatureMethod, sha512},
		{"ECDSA on P-256", samlOnCurve(t, elliptic.P256()), dsig.ECDSASHA256SignatureMethod, samlSHA256},
		{"ECDSA on P-384", samlOnCurve(t, elliptic.P384()), dsig.ECDSASHA384SignatureMethod, sha384},
		{"ECDSA on P-521", samlOnCurve(t, elliptic.P521()), dsig.ECDSASHA512SignatureMethod, sha512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := samlSigned(t, samlRight().xml(), samlAssertedID, tc.by, func(f *samlForm) { f.signs, f.digests = tc.signs, tc.digests })
			covered, err := samlVerified(t, doc, tc.by)
			require.NoError(t, err)
			assert.Equal(t, samlAssertedID, attributeOf(covered, "ID"))

			_, err = samlVerified(t, samlSwapped(t, doc, samlAlice.Address, samlForgedAddress), tc.by)
			require.Error(t, err)
			assert.NotErrorIs(t, err, errOtherSigner)
		})
	}

	for _, tc := range []struct {
		name    string
		by      samlKey
		form    func(*samlForm)
		trusted []samlKey
	}{
		{"one certificate, which is not named", theirs, naming(), []samlKey{theirs}},
		{"the second of two, which is not named", theirs, naming(), []samlKey{other, theirs}},
		{"the second of two, which is named", theirs, naming(theirs), []samlKey{other, theirs}},
		{"named beside somebody else's", theirs, naming(other, theirs), []samlKey{theirs}},
		{"broken into lines", theirs, func(f *samlForm) { f.brokenBy = "\n" }, []samlKey{theirs}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := samlVerified(t, samlSigned(t, samlRight().xml(), samlAssertedID, tc.by, tc.form), tc.trusted...)
			assert.NoError(t, err)
		})
	}

	t.Run("a name of a key that is no certificate", func(t *testing.T) {
		t.Parallel()
		doc := samlSigned(t, samlRight().xml(), samlAssertedID, theirs, naming())
		doc = samlSwapped(t, doc, "</ds:SignatureValue>", "</ds:SignatureValue><ds:KeyInfo><ds:KeyName>one</ds:KeyName></ds:KeyInfo>")
		_, err := samlVerified(t, doc, other, theirs)
		assert.NoError(t, err)
	})

	ended := samlCertified(t, theirs.signer, samlNow-samlYearMs, samlNow-1000)
	for _, tc := range []struct {
		name    string
		by      samlKey
		form    func(*samlForm)
		trusted []samlKey
		is      error // nil for one of the library's own
	}{
		{"by another key, whose certificate is in it", other, naming(other), []samlKey{theirs}, errOtherSigner},
		{"by another key, under the provider's certificate", other, naming(theirs), []samlKey{theirs}, nil},
		{"by another key, which is not named", other, naming(), []samlKey{theirs}, nil},
		{"by another kind of key", theirs, naming(), []samlKey{samlOnCurve(t, elliptic.P256())}, errSignatureValue},
		{"by a certificate that has ended", ended, naming(ended), []samlKey{ended}, nil},
		{"where the provider has no certificate", theirs, naming(), nil, errOtherSigner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			covered, err := samlVerified(t, samlSigned(t, samlRight().xml(), samlAssertedID, tc.by, tc.form), tc.trusted...)
			require.Error(t, err)
			assert.Nil(t, covered)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		old, now string
		is       error
	}{
		{"a certificate that cannot be read", "<ds:X509Certificate>", "<ds:X509Certificate>*", errOtherSigner},
		{"a value that cannot be read", "<ds:SignatureValue>", "<ds:SignatureValue>*", errSignatureValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := samlVerified(t, samlSwapped(t, samlAnswer(t, theirs), tc.old, tc.now), theirs)
			assert.ErrorIs(t, err, tc.is)
		})
	}

	t.Run("no value", func(t *testing.T) {
		t.Parallel()
		_, err := samlVerified(t, strings.ReplaceAll(samlAnswer(t, theirs), "ds:SignatureValue", "ds:Value"), theirs)
		assert.ErrorIs(t, err, errSignatureValue)
	})

	t.Run("not signed", func(t *testing.T) {
		t.Parallel()
		_, err := samlVerified(t, samlRight().xml(), theirs)
		assert.ErrorIs(t, err, errNoSignature)
	})
}

func TestSignatureBytes(t *testing.T) {
	t.Parallel()
	text := base64.StdEncoding.EncodeToString
	rsa, p256, p521 := samlTheirs(t).certificate, samlOnCurve(t, elliptic.P256()).certificate, samlOnCurve(t, elliptic.P521()).certificate
	// numbers are two numbers of so many bytes, the first of which is 1 and the second 2.
	numbers := func(size int) []byte {
		raw := make([]byte, 2*size)
		raw[size-1], raw[2*size-1] = 1, 2
		return raw
	}
	inASN1, err := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(1), big.NewInt(2)})
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		by   *x509.Certificate
		text string
		want []byte
	}{
		{"RSA, as it is", rsa, text([]byte("any bytes")), []byte("any bytes")},
		{"broken into lines", rsa, " YW55\r\n\tIGJ5dGVz\n", []byte("any bytes")},
		{"P-256", p256, text(numbers(32)), inASN1},
		{"P-521, whose numbers fill no whole bytes", p521, text(numbers(66)), inASN1},
	} {
		got, err := signatureBytes(tc.by, tc.text)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
	}

	for _, tc := range []struct {
		name string
		by   *x509.Certificate
		text string
	}{
		{"no base64", rsa, "*"},
		{"two numbers in ASN.1", p256, text(inASN1)},
		{"a byte too few", p256, text(numbers(32)[1:])},
		{"a byte too many", p256, text(slices.Concat([]byte{0}, numbers(32)))},
		{"two numbers of another curve", p256, text(numbers(48))},
		{"nothing", p256, ""},
	} {
		_, err := signatureBytes(tc.by, tc.text)
		assert.ErrorIs(t, err, errSignatureValue, tc.name)
	}
}
