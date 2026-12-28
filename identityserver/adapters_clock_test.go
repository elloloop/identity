package identityserver

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	jwtfile "github.com/elloloop/identity/pkg/jwt/file"
)

// The keys the server makes or reads for itself are in force by the clock it
// was given, and so its tokens are checked by it.
func TestBuildSignerKeepsTheClock(t *testing.T) {
	t.Parallel()
	hostTime := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)
	clock := func() time.Time { return hostTime }

	for name, cfg := range map[string]*config.Config{
		"a key made for development": {},
		"the keys of a file":         {JWTKeysFile: keysFile(t, clock)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signer, stop, err := buildSigner(t.Context(), cfg, clock, zap.NewNop())
			require.NoError(t, err)
			t.Cleanup(stop)

			clocked, ok := signer.(interface{ Now() time.Time })
			require.True(t, ok)
			assert.Equal(t, hostTime, clocked.Now())
			keys := signer.Keys()
			require.Len(t, keys, 1)
			assert.True(t, keys[0].IsActive(hostTime))
			assert.False(t, keys[0].IsActive(hostTime.AddDate(-1, 0, 0)))
		})
	}
}

// keysFile is a file with one key that is in force for a day from now on the
// clock.
func keysFile(t *testing.T, clock func() time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.json")
	_, err := jwtfile.GenerateAndWrite(path, "host", 24*time.Hour, jwtfile.Options{Now: clock})
	require.NoError(t, err)
	return path
}
