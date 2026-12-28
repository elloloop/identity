package identityserver

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
)

// A server told to sign with a key service and given no key that can be read does not start.
func TestBuildKMSAWSSignerNeedsKeys(t *testing.T) {
	for name, keys := range map[string]string{"none": "", "no arn": "kid=", "only commas": ",,"} {
		signer, stop, err := buildKMSAWSSigner(t.Context(), &config.Config{JWTKMSKeys: keys}, nil, zap.NewNop())
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "GATEWAY_JWT_KMS_KEYS", name)
		assert.Nil(t, signer, name)
		stop()
	}
}
