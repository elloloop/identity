package samlidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	// signingKeyBits is the size of a generated signing key. RSA-SHA256 at
	// 2048 bits is what the SPs this package targets accept.
	signingKeyBits = 2048
	// serialNumberBits is the size of a generated certificate's random serial.
	serialNumberBits = 128
)

// KeyPair is a signing key and its self-signed certificate, in DER, the
// form a deployment stores: the key as PKCS#8, the certificate as X.509.
type KeyPair struct {
	KeyDER  []byte
	CertDER []byte
}

// GenerateKeyPair makes a signing key and a self-signed certificate valid
// from notBefore for validity, naming subject as its common name. A project
// generates its own, so no two projects sign with, or publish, the same key.
func GenerateKeyPair(subject string, notBefore time.Time, validity time.Duration) (KeyPair, error) {
	key, err := rsa.GenerateKey(rand.Reader, signingKeyBits)
	if err != nil {
		return KeyPair{}, fmt.Errorf("samlidp: generate signing key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialNumberBits))
	if err != nil {
		return KeyPair{}, fmt.Errorf("samlidp: generate certificate serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: subject},
		NotBefore:    notBefore.UTC(),
		NotAfter:     notBefore.UTC().Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return KeyPair{}, fmt.Errorf("samlidp: create signing certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return KeyPair{}, fmt.Errorf("samlidp: encode signing key: %w", err)
	}
	return KeyPair{KeyDER: keyDER, CertDER: certDER}, nil
}

// Check refuses a pair nothing could be signed with: a key that is no RSA key,
// a certificate that does not parse, and one that is not the key's.
func (p KeyPair) Check() error {
	parsed, err := x509.ParsePKCS8PrivateKey(p.KeyDER)
	if err != nil {
		return fmt.Errorf("samlidp: parse signing key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return errors.New("samlidp: signing key is not an RSA key")
	}
	cert, err := x509.ParseCertificate(p.CertDER)
	if err != nil {
		return fmt.Errorf("samlidp: parse signing certificate: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return errors.New("samlidp: certificate does not match private key")
	}
	return nil
}

// CertificateFingerprint is the SHA-256 of a DER certificate in hex, the
// form an operator compares with what an SP has imported.
func CertificateFingerprint(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

// CertificateNotAfter returns when a DER certificate expires.
func CertificateNotAfter(certDER []byte) (time.Time, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return time.Time{}, fmt.Errorf("samlidp: parse certificate: %w", err)
	}
	return cert.NotAfter, nil
}
