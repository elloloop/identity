package service

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

func p256PublicKey(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	return private, der
}

func TestValidNonHumanIdentityPublicKeyAcceptsOnlyCanonicalP256Keys(t *testing.T) {
	_, p256 := p256PublicKey(t, elliptic.P256())
	_, p384 := p256PublicKey(t, elliptic.P384())
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed, err := x509.MarshalPKIXPublicKey(edPublic)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)

	require.True(t, validNonHumanIdentityPublicKey(NonHumanIdentityKeyECDSAP256, p256))
	for name, c := range map[string]struct {
		algorithm string
		der       []byte
	}{
		"ed25519 key":      {NonHumanIdentityKeyECDSAP256, ed},
		"ed25519 label":    {"ed25519", ed},
		"p256 as ed25519":  {"ed25519", p256},
		"p384":             {NonHumanIdentityKeyECDSAP256, p384},
		"rsa":              {NonHumanIdentityKeyECDSAP256, rsaDER},
		"unknown":          {"", p256},
		"empty":            {NonHumanIdentityKeyECDSAP256, nil},
		"trailing byte":    {NonHumanIdentityKeyECDSAP256, append(append([]byte{}, p256...), 0)},
		"not der":          {NonHumanIdentityKeyECDSAP256, []byte("not a key")},
		"oversized":        {NonHumanIdentityKeyECDSAP256, make([]byte, maxNonHumanIdentityPublicKeyBytes+1)},
		"raw ed25519 key":  {NonHumanIdentityKeyECDSAP256, edPublic},
		"p256 wrong label": {"ECDSA_P256", p256},
	} {
		require.False(t, validNonHumanIdentityPublicKey(c.algorithm, c.der), name)
	}
}

func TestVerifyNonHumanIdentityKeySignatureAcceptsOnlyDERECDSAOverSHA256(t *testing.T) {
	message := []byte(`{"nonce":"n"}`)
	private, p256 := p256PublicKey(t, elliptic.P256())
	digest := sha256.Sum256(message)
	r, sv, err := ecdsa.Sign(rand.Reader, private, digest[:])
	require.NoError(t, err)
	signature, err := asn1.Marshal(struct{ R, S *big.Int }{r, sv})
	require.NoError(t, err)
	key := &NonHumanIdentityKey{PublicKey: p256, Algorithm: NonHumanIdentityKeyECDSAP256}
	require.True(t, verifyNonHumanIdentityKeySignature(key, message, signature))
	require.False(t, verifyNonHumanIdentityKeySignature(key, []byte("other"), signature))
	require.False(t, verifyNonHumanIdentityKeySignature(&NonHumanIdentityKey{PublicKey: p256, Algorithm: "ed25519"}, message, signature))
	raw := append(r.FillBytes(make([]byte, 32)), sv.FillBytes(make([]byte, 32))...)
	require.False(t, verifyNonHumanIdentityKeySignature(key, message, raw), "a raw r and s signature")
	unhashed, err := ecdsa.SignASN1(rand.Reader, private, message)
	require.NoError(t, err)
	require.False(t, verifyNonHumanIdentityKeySignature(key, message, unhashed), "a signature over the message, not its digest")

	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed, err := x509.MarshalPKIXPublicKey(edPublic)
	require.NoError(t, err)
	edSignature := ed25519.Sign(edPrivate, message)
	require.False(t, verifyNonHumanIdentityKeySignature(&NonHumanIdentityKey{PublicKey: ed, Algorithm: "ed25519"}, message, edSignature), "an Ed25519 key")
	require.False(t, verifyNonHumanIdentityKeySignature(&NonHumanIdentityKey{PublicKey: ed, Algorithm: NonHumanIdentityKeyECDSAP256}, message, edSignature))

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	require.False(t, verifyNonHumanIdentityKeySignature(&NonHumanIdentityKey{PublicKey: rsaDER, Algorithm: NonHumanIdentityKeyECDSAP256}, message, signature))
	require.False(t, verifyNonHumanIdentityKeySignature(&NonHumanIdentityKey{PublicKey: []byte("garbage"), Algorithm: NonHumanIdentityKeyECDSAP256}, message, signature))
}

func TestNonHumanIdentityKeyStopsWorkingAtItsRevocationTime(t *testing.T) {
	require.False(t, (&NonHumanIdentityKey{}).revokedBy(5000))
	require.False(t, (&NonHumanIdentityKey{RevokedAtMs: 5001}).revokedBy(5000))
	require.True(t, (&NonHumanIdentityKey{RevokedAtMs: 5000}).revokedBy(5000))
	require.True(t, (&NonHumanIdentityKey{RevokedAtMs: 4999}).revokedBy(5000))
}

func TestNonHumanIdentityKeyRevocationReasonsAndResults(t *testing.T) {
	for _, reason := range []string{NonHumanIdentityKeyUnenrolled, NonHumanIdentityKeyDeviceRetired, NonHumanIdentityKeyRemoved, NonHumanIdentityKeyCompromised} {
		require.True(t, validNonHumanIdentityKeyRevocationReason(reason))
	}
	require.False(t, validNonHumanIdentityKeyRevocationReason(""))
	require.False(t, validNonHumanIdentityKeyRevocationReason("RELEASED"))
	require.False(t, validNonHumanIdentityKeyRevocationReason(NonHumanIdentityKeyStopped), "a registrar cannot say a person stopped the key")
	require.Equal(t, "denied", registrationResult(errNonHumanIdentityKeyRegistrar))
	require.Equal(t, "invalid", registrationResult(ErrInvalidArgument))
	require.Equal(t, "error", registrationResult(ErrUnavailable))
}

func TestNewNonHumanIdentityKeyServiceRefusesWhatCannotServeIt(t *testing.T) {
	auth := func(configure func(*config.Config)) *AuthService {
		svc := newTestAuthService(t, newFakeRepo())
		svc.cfg.NonHumanIdentityKeysEnabled, svc.cfg.AgentsEnabled, svc.cfg.RevocationMode = true, true, config.RevocationModeSession
		svc.cfg.JWTIssuer, svc.cfg.JWTAudience, svc.cfg.DefaultProjectID = "https://auth.example.test", "https://api.example.test", "project"
		configure(svc.cfg)
		return svc
	}
	asConfigured := func(*config.Config) {}
	store := newNonHumanIdentityKeyStore(newFakeRepo())

	_, err := NewNonHumanIdentityKeyService(nil, newFakeControlPlaneStore(), store, nil)
	require.ErrorIs(t, err, ErrNonHumanIdentityKeysDisabled)
	_, err = NewNonHumanIdentityKeyService(auth(func(c *config.Config) { c.NonHumanIdentityKeysEnabled = false }), newFakeControlPlaneStore(), store, nil)
	require.ErrorIs(t, err, ErrNonHumanIdentityKeysDisabled)
	_, err = NewNonHumanIdentityKeyService(auth(func(c *config.Config) { c.JWTAudience = "" }), newFakeControlPlaneStore(), store, nil)
	require.ErrorContains(t, err, config.EnvJwtAudience)
	_, err = NewNonHumanIdentityKeyService(auth(func(c *config.Config) { c.AgentsEnabled = false }), newFakeControlPlaneStore(), store, nil)
	require.ErrorContains(t, err, config.EnvAgentsEnabled, "agent tokens stop with agent accounts")
	_, err = NewNonHumanIdentityKeyService(auth(asConfigured), nil, store, nil)
	require.ErrorContains(t, err, "control plane")
	_, err = NewNonHumanIdentityKeyService(auth(asConfigured), newFakeControlPlaneStore(), newFakeRepo(), nil)
	require.ErrorContains(t, err, "postgres repository")
	_, err = NewNonHumanIdentityKeyService(auth(asConfigured), newFakeControlPlaneStore(), store, nil)
	require.NoError(t, err)
}

func TestNonHumanIdentityKeyMetricsRegisterOnce(t *testing.T) {
	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(prometheus.NewCounterVec(prometheus.CounterOpts{Name: "identity_non_human_identity_keys_revoked_total", Help: "taken"}, []string{"schedule"})))
	_, err := newNonHumanIdentityKeyMetrics(reg)
	require.Error(t, err)
	_, err = newNonHumanIdentityKeyMetrics(nil)
	require.NoError(t, err)
}
