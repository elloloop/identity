package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/config"
)

func samlTestKeyCert(t *testing.T) (key, cert string) {
	t.Helper()
	return samlTestKeyCertUntil(t, time.Now().Add(time.Hour))
}

// samlTestKeyCertUntil makes a key and its certificate, which ends at notAfter.
func samlTestKeyCertUntil(t *testing.T, notAfter time.Time) (key, cert string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    notAfter.AddDate(-2, 0, 0),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return key, cert
}

func TestNoteSAMLCertificate(t *testing.T) {
	t.Parallel()
	now := time.Date(2031, time.March, 1, 12, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		left time.Duration
		want string
	}{
		"expired":         {-day, "saml_idp_certificate_expired"},
		"ends now":        {0, "saml_idp_certificate_expired"},
		"ends in 10 days": {10 * day, "saml_idp_certificate_expires"},
		"ends in 30 days": {30 * day, ""},
		"ends in a year":  {365 * day, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, cert := samlTestKeyCertUntil(t, now.Add(tc.left))
			pair, err := hostSAMLPair(&config.Config{SAMLIDPEnabled: true, SAMLSigningKey: key, SAMLSigningCert: cert})
			require.NoError(t, err, "no certificate stops the start for its age")
			core, lines := observer.New(zap.DebugLevel)
			require.NoError(t, noteSAMLCertificate(pair.CertDER, now, zap.New(core)))
			if tc.want == "" {
				assert.Empty(t, lines.All())
				return
			}
			require.Len(t, lines.All(), 1)
			said := lines.All()[0]
			assert.Equal(t, tc.want, said.Message)
			assert.Equal(t, zap.WarnLevel, said.Level)
			notAfter, ok := said.ContextMap()["not_after"].(time.Time)
			require.True(t, ok)
			assert.True(t, notAfter.Equal(now.Add(tc.left)))
		})
	}
}

func TestNoteSAMLCertificate_RefusesWhatIsNone(t *testing.T) {
	t.Parallel()
	err := noteSAMLCertificate([]byte("not a certificate"), time.Now(), zap.NewNop())
	require.ErrorContains(t, err, "GATEWAY_SAML_SIGNING_CERT")
}
