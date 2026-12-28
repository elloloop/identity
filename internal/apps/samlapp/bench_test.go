package samlapp

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/samlidp"
)

const (
	testNow    = int64(1_800_000_000_000)
	testSSO    = "https://auth.example.com/saml/sso"
	testSLO    = "https://auth.example.com/saml/slo"
	testUs     = "https://auth.example.com/saml/metadata"
	testApp    = "https://wiki.example.com/saml"
	testACS    = "https://wiki.example.com/acs"
	testGone   = "https://wiki.example.com/slo"
	rsaSHA256  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	rsaSHA1    = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	curveSHA2  = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	aRequest   = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_one" Version="2.0" IssueInstant="2027-01-15T08:00:00Z" Destination="https://auth.example.com/saml/sso" AssertionConsumerServiceURL="https://wiki.example.com/acs"><saml:Issuer>https://wiki.example.com/saml</saml:Issuer></samlp:AuthnRequest>`
	aSignOut   = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_out" Version="2.0" IssueInstant="2027-01-15T08:00:00Z" Destination="https://auth.example.com/saml/slo"><saml:Issuer>https://wiki.example.com/saml</saml:Issuer><saml:NameID>alice@acme.example</saml:NameID><samlp:SessionIndex>session-1</samlp:SessionIndex></samlp:LogoutRequest>`
	theIssuer  = `<saml:Issuer>https://wiki.example.com/saml</saml:Issuer>`
	theSession = `<samlp:SessionIndex>session-1</samlp:SessionIndex>`
	theName    = `<saml:NameID>alice@acme.example</saml:NameID>`
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// signer is a key an app signs with, and its certificate.
type signer struct {
	key  crypto.Signer
	cert *x509.Certificate
}

var (
	appKey   = sync.OnceValue(func() signer { return signerOf(must(rsa.GenerateKey(rand.Reader, 2048))) })
	otherKey = sync.OnceValue(func() signer { return signerOf(must(rsa.GenerateKey(rand.Reader, 2048))) })
	curveKey = sync.OnceValue(func() signer { return signerOf(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))) })

	ourPair   = sync.OnceValue(func() samlidp.KeyPair { return pairFrom(testNow) })
	otherPair = sync.OnceValue(func() samlidp.KeyPair { return pairFrom(testNow) })
)

// signerOf gives a key a certificate that ran out long ago: only its key counts.
func signerOf(key crypto.Signer) signer {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Wiki"},
		NotBefore: time.UnixMilli(testNow).AddDate(-6, 0, 0), NotAfter: time.UnixMilli(testNow).AddDate(-5, 0, 0),
	}
	der := must(x509.CreateCertificate(rand.Reader, template, template, key.Public(), key))
	return signer{key: key, cert: must(x509.ParseCertificate(der))}
}

func pairFrom(atMs int64) samlidp.KeyPair {
	return must(samlidp.GenerateKeyPair("Example SAML signing key", time.UnixMilli(atMs).Add(-time.Hour), 24*time.Hour))
}

// with changes a part of a document that has to be in it.
func with(t *testing.T, doc, old, now string) string {
	t.Helper()
	require.Contains(t, doc, old)
	return strings.ReplaceAll(doc, old, now)
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return doc
}

func inForm(doc []byte) Sent {
	return Sent{Message: base64.StdEncoding.EncodeToString(doc)}
}

func packed(tb testing.TB, doc []byte) []byte {
	tb.Helper()
	var small bytes.Buffer
	w, err := flate.NewWriter(&small, flate.DefaultCompression)
	require.NoError(tb, err)
	_, err = w.Write(doc)
	require.NoError(tb, err)
	require.NoError(tb, w.Close())
	return small.Bytes()
}

// inAddress is a message that nobody signed, as an app sends it in an address.
func inAddress(tb testing.TB, doc, relayState string) Sent {
	tb.Helper()
	sent := Sent{Message: base64.StdEncoding.EncodeToString(packed(tb, []byte(doc))), RelayState: relayState}
	sent.Query = "SAMLRequest=" + url.QueryEscape(sent.Message)
	if relayState != "" {
		sent.Query += "&RelayState=" + url.QueryEscape(relayState)
	}
	return sent
}

// signedAddress is a message in an address whose query is signed as it stands.
func signedAddress(t *testing.T, sent Sent, by signer, method string, hash crypto.Hash) Sent {
	t.Helper()
	sent.SigAlg = method
	sent.Query += "&SigAlg=" + url.QueryEscape(method)
	digest := hash.New()
	digest.Write([]byte(sent.Query))
	signature, err := by.key.Sign(rand.Reader, digest.Sum(nil), hash)
	require.NoError(t, err)
	sent.Signature = base64.StdEncoding.EncodeToString(asStandard(t, by, signature))
	sent.Query += "&Signature=" + url.QueryEscape(sent.Signature)
	return sent
}

// asStandard writes a signature the way the standard has it: one of ECDSA as its two numbers side by side.
func asStandard(t *testing.T, by signer, signature []byte) []byte {
	t.Helper()
	if _, isECDSA := by.key.(*ecdsa.PrivateKey); !isECDSA {
		return signature
	}
	var numbers struct{ R, S *big.Int }
	_, err := asn1.Unmarshal(signature, &numbers)
	require.NoError(t, err)
	return append(numbers.R.FillBytes(make([]byte, 32)), numbers.S.FillBytes(make([]byte, 32))...)
}

// signatureBy makes an app's signature of the top element of a document.
func signatureBy(t *testing.T, top *etree.Element, by signer, hash crypto.Hash) *etree.Element {
	t.Helper()
	signing, err := dsig.NewSigningContext(by.key, [][]byte{by.cert.Raw})
	require.NoError(t, err)
	signing.Hash = hash
	signing.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signature, err := signing.ConstructSignature(top, true)
	require.NoError(t, err)
	for _, child := range signature.ChildElements() {
		if child.Tag == "SignatureValue" {
			value, err := base64.StdEncoding.DecodeString(child.Text())
			require.NoError(t, err)
			child.SetText(base64.StdEncoding.EncodeToString(asStandard(t, by, value)))
		}
	}
	return signature
}

// signedForm signs a document as an app does that sends it in a form.
func signedForm(t *testing.T, doc string, by signer, hash crypto.Hash) string {
	t.Helper()
	top := topOf(t, []byte(doc))
	signature := signatureBy(t, top, by, hash)
	top.InsertChildAt(1, signature)
	return textOf(t, top)
}

func topOf(t *testing.T, doc []byte) *etree.Element {
	t.Helper()
	tree := etree.NewDocument()
	require.NoError(t, tree.ReadFromBytes(doc))
	require.NotNil(t, tree.Root())
	return tree.Root()
}

func textOf(t *testing.T, top *etree.Element) string {
	t.Helper()
	text, err := written(top)
	require.NoError(t, err)
	return string(text)
}
