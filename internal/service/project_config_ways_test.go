package service

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/settings"
)

func TestReplacementConfigKeepsAddressKeys(t *testing.T) {
	t.Parallel()

	const keys = `{"version":3,"key_enc":"ct-now","made_at_ms":1700000000000,"before_key_enc":"ct-before"}`
	const stored = `{"access":{"mode":"open"},"address_keys":` + keys + `,` +
		`"oauth":{"google":{"client_id":"google-id","client_secret_enc":"ct-google"}}}`
	kept := settings.AddressKeys{Version: 3, KeyEnc: "ct-now", MadeAtMs: 1_700_000_000_000, BeforeKeyEnc: "ct-before"}

	for name, sent := range map[string]string{
		"not sent":                       `{"access":{"mode":"closed"}}`,
		"sent as it was read":            `{"address_keys":{"version":3,"made_at_ms":1700000000000}}`,
		"another version":                `{"address_keys":{"version":9,"made_at_ms":1}}`,
		"emptied":                        `{"address_keys":null}`,
		"another spelling of the object": `{"Address_Keys":{"version":9}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			next, err := replacementConfig(nil, stored, sent)
			require.NoError(t, err)
			cfg, err := ParseProjectConfig(next)
			require.NoError(t, err)
			assert.Equal(t, kept, cfg.AddressKeys)
		})
	}

	for name, sent := range map[string]string{
		"address_keys.key_enc":        `{"address_keys":{"version":3,"key_enc":"mine"}}`,
		"address_keys.before_key_enc": `{"address_keys":{"before_key_enc":"mine"}}`,
	} {
		t.Run("a key of somebody's own in "+name, func(t *testing.T) {
			t.Parallel()
			for _, current := range []string{stored, "{}"} {
				_, err := replacementConfig(nil, current, sent)
				require.ErrorIs(t, err, ErrInvalidArgument)
				assert.ErrorContains(t, err, name)
				assert.ErrorContains(t, err, rpcSetProjectSecret)
				assert.ErrorContains(t, err, settings.SecretAddressKey)
				assert.NotContains(t, err.Error(), "mine")
			}
		})
	}

	t.Run("a key under another spelling", func(t *testing.T) {
		t.Parallel()
		_, err := replacementConfig(nil, stored, `{"ADDRESS_KEYS":{"Key_Enc":"mine"}}`)
		require.ErrorIs(t, err, ErrInvalidArgument)
	})

	t.Run("none stored", func(t *testing.T) {
		t.Parallel()
		next, err := replacementConfig(nil, `{"access":{"mode":"open"}}`, `{"address_keys":{"version":4}}`)
		require.NoError(t, err)
		assert.JSONEq(t, `{}`, next)
	})

	t.Run("the other secrets as before", func(t *testing.T) {
		t.Parallel()
		next, err := replacementConfig(nil, stored, `{"oauth":{"google":{"client_id":"google-id"}}}`)
		require.NoError(t, err)
		assert.JSONEq(t, `{"address_keys":`+keys+`,"oauth":{"google":{"client_id":"google-id","client_secret_enc":"ct-google"}}}`, next)
	})
}

func TestLockoutWithinProofsKept(t *testing.T) {
	t.Parallel()

	settingsOf := func(lockout, kept int) string {
		return `{"login":{"lockout_seconds":` + strconv.Itoa(lockout) + `},"ways":{"times":{"proof_kept_seconds":` + strconv.Itoa(kept) + `}}}`
	}
	server := NewHostBounds(&config.Config{LoginLockoutSeconds: 90_000})

	for name, tc := range map[string]struct {
		current, next string
		bounds        HostBounds
		refused       bool
	}{
		"equal":                         {current: "{}", next: settingsOf(86_400, 86_400)},
		"one second above":              {current: "{}", next: settingsOf(86_401, 86_400), refused: true},
		"the lockout changed":           {current: settingsOf(900, 86_400), next: settingsOf(90_000, 86_400), refused: true},
		"the proofs changed":            {current: settingsOf(90_000, 90_000), next: settingsOf(90_000, 86_400), refused: true},
		"both changed and equal":        {current: settingsOf(900, 86_400), next: settingsOf(172_800, 172_800)},
		"neither changed and too long":  {current: settingsOf(90_000, 86_400), next: settingsOf(90_000, 86_400)},
		"too long and made shorter":     {current: settingsOf(90_000, 86_400), next: settingsOf(900, 86_400)},
		"a stored one that is not read": {current: "not json", next: settingsOf(90_000, 86_400), refused: true},
		"the server's, proofs changed": {
			current: `{"ways":{"times":{"proof_kept_seconds":172800}}}`, next: `{"ways":{"times":{"proof_kept_seconds":86400}}}`,
			bounds: server, refused: true,
		},
		"the server's, kept long enough": {
			current: "{}", next: `{"ways":{"times":{"proof_kept_seconds":90000}}}`, bounds: server,
		},
		"the server's, nothing changed": {current: "{}", next: `{"access":{"mode":"open"}}`, bounds: server},
		"the project's own over the server's": {
			current: "{}", next: `{"login":{"lockout_seconds":900},"ways":{"times":{"proof_kept_seconds":80000}}}`, bounds: server,
		},
		"the project on its own values, not the server's": {
			current: "{}", next: `{"login":{"source":"project"},"ways":{"times":{"proof_kept_seconds":80000}}}`, bounds: server,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := validateProjectConfigWithin(tc.current, tc.next, tc.bounds)
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.ErrorContains(t, err, config.PolicyLockoutSeconds)
			assert.ErrorContains(t, err, proofsKeptPath)
		})
	}
}
