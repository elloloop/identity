package samlidp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

const (
	testKeyValidity = 24 * time.Hour
	certOpen        = "<ds:X509Certificate>"
	certClose       = "</ds:X509Certificate>"
)

func newKeyPairIssuer(t *testing.T, subject string, retiring ...[]byte) (*RSAIssuer, KeyPair) {
	t.Helper()
	pair, err := GenerateKeyPair(subject, time.Now(), testKeyValidity)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	iss, err := NewRSAIssuerFromKeyPair(pair, retiring...)
	if err != nil {
		t.Fatalf("NewRSAIssuerFromKeyPair: %v", err)
	}
	return iss, pair
}

// metadataCertPublicKey returns the public key of the first certificate a
// metadata document publishes, which is what an SP imports to check
// assertions.
func metadataCertPublicKey(t *testing.T, metadata []byte) *rsa.PublicKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(between(t, string(metadata), certOpen, certClose))
	if err != nil {
		t.Fatalf("decode metadata certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse metadata certificate: %v", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("metadata certificate is not RSA")
	}
	return pub
}

func TestGenerateKeyPair_MakesAKeyOnlyItsCertificateMatches(t *testing.T) {
	first, firstPair := newKeyPairIssuer(t, "project a")
	_, secondPair := newKeyPairIssuer(t, "project b")

	if string(firstPair.CertDER) == string(secondPair.CertDER) || string(firstPair.KeyDER) == string(secondPair.KeyDER) {
		t.Fatal("two generated key pairs are the same")
	}
	if _, err := NewRSAIssuerFromKeyPair(KeyPair{KeyDER: firstPair.KeyDER, CertDER: secondPair.CertDER}); err == nil {
		t.Fatal("a certificate that is not the key's must be refused")
	}
	notAfter, err := CertificateNotAfter(firstPair.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(notAfter) > testKeyValidity || time.Until(notAfter) < testKeyValidity-time.Minute {
		t.Fatalf("certificate expires %v, want about %v from now", notAfter, testKeyValidity)
	}
	if CertificateFingerprint(firstPair.CertDER) == CertificateFingerprint(secondPair.CertDER) {
		t.Fatal("distinct certificates share a fingerprint")
	}
	if !strings.Contains(string(mustMetadata(t, first)), base64.StdEncoding.EncodeToString(firstPair.CertDER)) {
		t.Fatal("metadata does not publish the issuer's certificate")
	}
}

func mustMetadata(t *testing.T, iss *RSAIssuer) []byte {
	t.Helper()
	md, err := iss.Metadata(testIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return md
}

// An assertion one project's key signed verifies against that project's
// metadata and fails against another's: a service provider that imported
// project B's metadata cannot be made to accept what project A signed.
func TestIssue_AnAssertionSignedForOneProjectFailsAgainstAnothersMetadata(t *testing.T) {
	issuerA, _ := newKeyPairIssuer(t, "project a")
	issuerB, _ := newKeyPairIssuer(t, "project b")
	sp := ServiceProvider{EntityID: "https://sp.example.test/saml", ACSURL: "https://sp.example.test/acs"}
	req := AuthnRequestInfo{ID: "_req1", Issuer: sp.EntityID}

	resp, err := issuerA.Issue(context.Background(), testIdentity, sp, Subject{NameID: "alice@example.test"}, req)
	if err != nil {
		t.Fatal(err)
	}
	pubA := metadataCertPublicKey(t, mustMetadata(t, issuerA))
	pubB := metadataCertPublicKey(t, mustMetadata(t, issuerB))

	if err := assertionSignatureError(t, string(resp.XML), pubA); err != nil {
		t.Fatalf("project A's metadata must verify project A's assertion: %v", err)
	}
	if err := assertionSignatureError(t, string(resp.XML), pubB); err == nil {
		t.Fatal("project A's assertion verified against project B's metadata")
	}
}

// A rotation publishes the key it replaced next to the new one for as long as
// it is given the retiring certificate, and signs only with the new key.
func TestMetadata_PublishesRetiringCertificatesButSignsWithTheCurrentKey(t *testing.T) {
	_, previous := newKeyPairIssuer(t, "project a, before")
	current, currentPair := newKeyPairIssuer(t, "project a", previous.CertDER)

	md := string(mustMetadata(t, current))
	if got := strings.Count(md, `<md:KeyDescriptor use="signing"`); got != 2 {
		t.Fatalf("metadata publishes %d signing certificates, want the current and the retiring one", got)
	}
	first := between(t, md, certOpen, certClose)
	if first != base64.StdEncoding.EncodeToString(currentPair.CertDER) {
		t.Fatal("the current certificate must be published first")
	}
	if !strings.Contains(md, base64.StdEncoding.EncodeToString(previous.CertDER)) {
		t.Fatal("the retiring certificate is not published")
	}

	sp := ServiceProvider{EntityID: "https://sp.example.test/saml", ACSURL: "https://sp.example.test/acs"}
	resp, err := current.Issue(context.Background(), testIdentity, sp, Subject{NameID: "alice@example.test"}, AuthnRequestInfo{ID: "_req1", Issuer: sp.EntityID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.XML), base64.StdEncoding.EncodeToString(currentPair.CertDER)) ||
		strings.Contains(string(resp.XML), base64.StdEncoding.EncodeToString(previous.CertDER)) {
		t.Fatal("an assertion must carry the current certificate only")
	}
}

func TestNewRSAIssuerFromKeyPair_RefusesUnreadableMaterial(t *testing.T) {
	_, pair := newKeyPairIssuer(t, "project a")
	for name, tc := range map[string]struct {
		pair     KeyPair
		retiring [][]byte
	}{
		"key":      {pair: KeyPair{KeyDER: []byte("nope"), CertDER: pair.CertDER}},
		"cert":     {pair: KeyPair{KeyDER: pair.KeyDER, CertDER: []byte("nope")}},
		"retiring": {pair: pair, retiring: [][]byte{[]byte("nope")}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewRSAIssuerFromKeyPair(tc.pair, tc.retiring...); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
