package passkeys

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The options of a sign-in that has to prove the person require it of the device, with a list of keys or without.
func TestBeginUserVerifiedAuthentication(t *testing.T) {
	t.Parallel()
	svc, err := NewWebAuthnService(Config{RPID: "acme.example", RPName: "Acme", Origin: "https://acme.example"})
	require.NoError(t, err)
	key := base64.RawURLEncoding.EncodeToString([]byte("key-1"))

	for name, allowed := range map[string][]string{"any key of the device": nil, "one of theirs": {key}} {
		options, challenge, err := svc.BeginUserVerifiedAuthentication(allowed)
		require.NoError(t, err, name)
		var asked struct {
			PublicKey struct {
				Challenge        string           `json:"challenge"`
				UserVerification string           `json:"userVerification"`
				AllowCredentials []map[string]any `json:"allowCredentials"`
			} `json:"publicKey"`
		}
		require.NoError(t, json.Unmarshal([]byte(options), &asked), name)
		assert.Equal(t, "required", asked.PublicKey.UserVerification, name)
		assert.Equal(t, challenge, asked.PublicKey.Challenge, name)
		assert.NotEmpty(t, challenge, name)
		require.Len(t, asked.PublicKey.AllowCredentials, len(allowed), name)
		if len(allowed) == 1 {
			assert.Equal(t, key, asked.PublicKey.AllowCredentials[0]["id"])
		}
	}

	_, _, err = svc.BeginUserVerifiedAuthentication([]string{"not base64!"})
	require.Error(t, err)
}
