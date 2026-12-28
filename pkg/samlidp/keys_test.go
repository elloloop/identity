package samlidp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKeyValidity = 24 * time.Hour

func newKeyPair(t *testing.T, subject string) KeyPair {
	t.Helper()
	pair, err := GenerateKeyPair(subject, time.Now(), testKeyValidity)
	require.NoError(t, err)
	return pair
}

func TestGenerateKeyPair_MakesAKeyOnlyItsCertificateMatches(t *testing.T) {
	t.Parallel()
	first, second := newKeyPair(t, "project a"), newKeyPair(t, "project b")

	require.NoError(t, first.Check())
	require.NoError(t, second.Check())
	assert.NotEqual(t, first.CertDER, second.CertDER)
	assert.NotEqual(t, first.KeyDER, second.KeyDER)
	assert.NotEqual(t, CertificateFingerprint(first.CertDER), CertificateFingerprint(second.CertDER))

	notAfter, err := CertificateNotAfter(first.CertDER)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(testKeyValidity), notAfter, time.Minute)
	_, err = CertificateNotAfter([]byte("nope"))
	require.Error(t, err)
}

func TestCheckRefusesAPairNothingCanBeSignedWith(t *testing.T) {
	t.Parallel()
	pair, other := newKeyPair(t, "project a"), newKeyPair(t, "project b")
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	curveDER, err := x509.MarshalPKCS8PrivateKey(curve)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		pair KeyPair
		says string
	}{
		"a key that cannot be read":         {KeyPair{KeyDER: []byte("nope"), CertDER: pair.CertDER}, "parse signing key"},
		"a key that is no RSA key":          {KeyPair{KeyDER: curveDER, CertDER: pair.CertDER}, "not an RSA key"},
		"a certificate that cannot be read": {KeyPair{KeyDER: pair.KeyDER, CertDER: []byte("nope")}, "parse signing certificate"},
		"the certificate of another key":    {KeyPair{KeyDER: pair.KeyDER, CertDER: other.CertDER}, "does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.ErrorContains(t, tc.pair.Check(), tc.says)
		})
	}
}
