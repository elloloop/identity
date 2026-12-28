package jwt_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/file"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/jwt/kmsaws"
)

// logoutSigner is what a server signs with: every token, and the word that a session ended.
type logoutSigner interface {
	jwt.Signer
	jwt.LogoutTokenSigner
	SignProgramToken(ctx context.Context, claims map[string]any) (string, error)
}

// logoutKMS is a key service that holds one key, whatever key it is asked for.
type logoutKMS struct{ key *rsa.PrivateKey }

func (k logoutKMS) GetPublicKey(
	_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options),
) (*kms.GetPublicKeyOutput, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.key.PublicKey)
	return &kms.GetPublicKeyOutput{
		KeyId:             in.KeyId,
		PublicKey:         der,
		KeyUsage:          kmstypes.KeyUsageTypeSignVerify,
		SigningAlgorithms: []kmstypes.SigningAlgorithmSpec{kmstypes.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
	}, err
}

func (k logoutKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	signature, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, in.Message)
	return &kms.SignOutput{KeyId: in.KeyId, Signature: signature}, err
}

func logoutSigners(t *testing.T) map[string]logoutSigner {
	t.Helper()
	fromFile, err := file.GenerateInMemory("kid", time.Hour, file.Options{})
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now()
	fromKMS, err := kmsaws.New(t.Context(), kmsaws.Config{
		API: logoutKMS{key: key},
		Keys: []kmsaws.KeyRef{
			{KID: "kid", KeyARN: "arn:key", NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)},
		},
	})
	require.NoError(t, err)
	return map[string]logoutSigner{"file": fromFile, "kms": fromKMS, "test": jwttest.NewSigner(t, "kid")}
}

// The word that a session ended says of itself what it is, so nothing that checks another token takes it, even where it
// holds every claim that token would have. That the same claims pass under the type of the other token is what shows
// that the type alone keeps the two apart.
func TestALogoutTokenIsNoIdToken(t *testing.T) {
	t.Parallel()
	now := time.Now()
	idToken := idTokenClaims()
	program := map[string]any{
		"iss": testIssuer, "sub": "user-1", "aud": "https://files.example.test", "client_id": "desktop",
		"act": map[string]any{"sub": "desktop"}, "grant": "grant", "scope": "files:read", "kind": jwt.SubjectHuman,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "jti",
	}

	plain := func(ctx context.Context, signer logoutSigner, claims map[string]any) (string, error) {
		return signer.SignClaims(ctx, claims)
	}
	kinds := []struct {
		name   string
		claims map[string]any
		sign   func(ctx context.Context, signer logoutSigner, claims map[string]any) (string, error)
		check  func(token string, keys jwt.KeyProvider) error
	}{
		{
			name: "access token", claims: jwt.Claims{Sub: "user-1"}.ClaimsMap(now, time.Minute), sign: plain,
			check: func(token string, keys jwt.KeyProvider) error {
				_, err := jwt.VerifyAccessToken(token, keys, "", "", false)
				return err
			},
		},
		{
			name: "token of a program", claims: program,
			sign: func(ctx context.Context, signer logoutSigner, claims map[string]any) (string, error) {
				return signer.SignProgramToken(ctx, claims)
			},
			check: func(token string, keys jwt.KeyProvider) error {
				_, err := jwt.VerifyProgramToken(token, keys, testIssuer)
				return err
			},
		},
		{
			name: "id token", claims: idToken, sign: plain,
			check: func(token string, keys jwt.KeyProvider) error {
				_, err := jwt.VerifyIDTokenHint(token, keys, testIssuer)
				return err
			},
		},
	}

	for name, signer := range logoutSigners(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, kind := range kinds {
				token, err := kind.sign(t.Context(), signer, kind.claims)
				require.NoError(t, err, kind.name)
				require.NoError(t, kind.check(token, signer), "the claims are good ones for %s", kind.name)

				word, err := signer.SignLogoutToken(t.Context(), kind.claims)
				require.NoError(t, err, kind.name)
				message, err := jws.Parse([]byte(word))
				require.NoError(t, err, kind.name)
				require.Len(t, message.Signatures(), 1)
				header := message.Signatures()[0].ProtectedHeaders()
				assert.Equal(t, "logout+jwt", header.Type(), kind.name)
				assert.Equal(t, signer.ActiveKID(), header.KeyID(), "an app finds the key among the published ones")
				assert.Error(t, kind.check(word, signer), "taken for %s", kind.name)
			}
		})
	}
}
