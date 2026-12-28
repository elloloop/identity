package service

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/samlidp"
)

// samlPair makes a key pair whose certificate names name.
func samlPair(t *testing.T, name string) samlidp.KeyPair {
	t.Helper()
	pair, err := samlidp.GenerateKeyPair(name, time.Unix(secretsTestSetAtSec, 0), samlTestKeyValidity)
	require.NoError(t, err)
	return pair
}

func TestSAMLSigningKeysOpen(t *testing.T) {
	t.Parallel()
	const project = "proj_a"
	vault, host := testSecretVault(), samlPair(t, "host")
	next := SAMLSigningKey{Pair: samlPair(t, "own"), RetiringCertDER: samlPair(t, "before").CertDER, RetiringUntilMs: 1_800_000_000_000}
	changes, err := samlKeyChanges(next)
	require.NoError(t, err)
	seal := func(projectID string, change secretChange) string {
		t.Helper()
		sealed, err := vault.seal(projectID, change.def, change.value, "", time.Unix(secretsTestSetAtSec, 0))
		require.NoError(t, err)
		return sealed
	}
	own := ProjectSAMLIDPConfig{
		KeySource: IntegrationSourceProject, SigningKeyEnc: seal(project, changes[0]), RetiringCertificateEnc: seal(project, changes[1]),
	}
	alone := own
	alone.RetiringCertificateEnc = ""
	unreadableBefore := own
	unreadableBefore.RetiringCertificateEnc = seal("proj_b", changes[1])
	anothers := own
	anothers.SigningKeyEnc = seal("proj_b", changes[0])

	for name, tc := range map[string]struct {
		project string
		section ProjectSAMLIDPConfig
		host    *samlidp.KeyPair
		want    *SAMLSigningKey
		fails   bool
		warns   int
	}{
		"its own, with the one before it":              {project: project, section: own, host: &host, want: &next},
		"its own alone":                                {project: project, section: alone, host: &host, want: &SAMLSigningKey{Pair: next.Pair}},
		"its own, where the one before cannot be read": {project: project, section: unreadableBefore, host: &host, want: &SAMLSigningKey{Pair: next.Pair}, warns: 1},
		"one sealed for another project":               {project: project, section: anothers, host: &host, fails: true},
		"its own, and none is stored":                  {project: project, section: ProjectSAMLIDPConfig{KeySource: IntegrationSourceProject}, host: &host, fails: true},
		"the host's":                                   {project: project, section: samlEnabled(IntegrationSourceHostDefault), host: &host, want: &SAMLSigningKey{Pair: host}},
		"the host's, and it has none":                  {project: project, section: samlEnabled(IntegrationSourceHostDefault), fails: true},
		"the host's own project":                       {project: samlTestDefaultProject, host: &host, want: &SAMLSigningKey{Pair: host}},
		"the host's own project, and it has none":      {project: samlTestDefaultProject},
		"the host's own project, turned off":           {project: samlTestDefaultProject, section: samlEnabled(IntegrationSourceNone), host: &host},
		"nothing said":                                 {project: project, host: &host},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logged, lines := observer.New(zapcore.WarnLevel)
			keys := NewSAMLSigningKeys(NewProjectSecrets(newFakeProjectSettings(), vault, nil)).
				WithHostKey(samlTestConfig(true), tc.host, zap.New(logged))
			key, err := keys.Open(samlScope(tc.project, "auth.acme.example", tc.section))
			require.Equal(t, tc.fails, err != nil, "%v", err)
			assert.Equal(t, tc.want, key)
			assert.Equal(t, tc.warns, lines.Len())
		})
	}
}

func TestSAMLSigningKeysReplace(t *testing.T) {
	t.Parallel()
	const project = "proj_a"
	first, second := samlPair(t, "first"), samlPair(t, "second")
	setUp := func(vault *ProjectSecretVault) (*SAMLSigningKeys, *fakeProjectSettings) {
		settings := newFakeProjectSettings()
		settings.config[project] = `{}`
		return NewSAMLSigningKeys(NewProjectSecrets(settings, vault, nil)), settings
	}
	// open is the key the project has now.
	open := func(t *testing.T, keys *SAMLSigningKeys, settings *fakeProjectSettings) *SAMLSigningKey {
		t.Helper()
		stored, err := ParseProjectConfig(settings.config[project])
		require.NoError(t, err)
		section := stored.SAMLIDP
		section.KeySource = IntegrationSourceProject
		key, err := keys.Open(samlScope(project, "auth.acme.example", section))
		require.NoError(t, err)
		return key
	}
	ctx := samlScope(project, "auth.acme.example", ProjectSAMLIDPConfig{})

	t.Run("the first, and then one after it", func(t *testing.T) {
		t.Parallel()
		keys, settings := setUp(testSecretVault())
		require.NoError(t, keys.Replace(ctx, func(current *SAMLSigningKey) (SAMLSigningKey, error) {
			assert.Nil(t, current)
			return SAMLSigningKey{Pair: first}, nil
		}))
		assert.Equal(t, &SAMLSigningKey{Pair: first}, open(t, keys, settings))

		after := SAMLSigningKey{Pair: second, RetiringCertDER: first.CertDER, RetiringUntilMs: 1_800_000_000_000}
		require.NoError(t, keys.Replace(ctx, func(current *SAMLSigningKey) (SAMLSigningKey, error) {
			assert.Equal(t, &SAMLSigningKey{Pair: first}, current)
			return after, nil
		}))
		assert.Equal(t, &after, open(t, keys, settings))

		require.NoError(t, keys.Replace(ctx, func(current *SAMLSigningKey) (SAMLSigningKey, error) {
			assert.Equal(t, &after, current)
			return SAMLSigningKey{Pair: current.Pair}, nil
		}))
		assert.Equal(t, &SAMLSigningKey{Pair: second}, open(t, keys, settings), "the one before it is no longer published")
		assert.NotContains(t, settings.config[project], base64.StdEncoding.EncodeToString(second.KeyDER)[:40], "no key is stored in the clear")
	})

	t.Run("next refuses", func(t *testing.T) {
		t.Parallel()
		keys, settings := setUp(testSecretVault())
		refused := errors.New("the one before is still published")
		require.Equal(t, refused, keys.Replace(ctx, func(*SAMLSigningKey) (SAMLSigningKey, error) { return SAMLSigningKey{}, refused }))
		assert.Zero(t, settings.writes)
	})

	t.Run("another setting changed meanwhile", func(t *testing.T) {
		t.Parallel()
		keys, settings := setUp(testSecretVault())
		asked := 0
		require.NoError(t, keys.Replace(ctx, func(*SAMLSigningKey) (SAMLSigningKey, error) {
			if asked++; asked == 1 {
				settings.config[project] = `{"access":{"mode":"invite"}}`
				settings.version[project]++
			}
			return SAMLSigningKey{Pair: first}, nil
		}))
		assert.Equal(t, 2, asked)
		assert.Equal(t, first, open(t, keys, settings).Pair)
		stored, err := ParseProjectConfig(settings.config[project])
		require.NoError(t, err)
		assert.Equal(t, AccessModeInvite, stored.Access.Mode, "the other change is kept")
	})

	t.Run("one that cannot be read", func(t *testing.T) {
		t.Parallel()
		keys, settings := setUp(testSecretVault())
		settings.config[project] = `{"saml_idp":{"key_source":"project","signing_key_enc":"sealed elsewhere"}}`
		require.NoError(t, keys.Replace(ctx, func(current *SAMLSigningKey) (SAMLSigningKey, error) {
			assert.Nil(t, current)
			return SAMLSigningKey{Pair: first}, nil
		}))
		assert.Equal(t, first, open(t, keys, settings).Pair)
	})

	t.Run("a server without a key to seal with", func(t *testing.T) {
		t.Parallel()
		keys, settings := setUp(NewProjectSecretVault(nil))
		err := keys.Replace(ctx, func(*SAMLSigningKey) (SAMLSigningKey, error) {
			assert.Fail(t, "nothing is made that cannot be kept")
			return SAMLSigningKey{}, nil
		})
		refused, is := errors.AsType[*identity.Refusal](err)
		require.True(t, is, "%v", err)
		assert.Equal(t, connect.CodeFailedPrecondition, refused.Code)
		assert.Equal(t, refusal.ServerKeyMissing, refused.Reason)
		assert.Zero(t, settings.writes)
	})

	t.Run("a call without a project", func(t *testing.T) {
		t.Parallel()
		keys, _ := setUp(testSecretVault())
		require.Error(t, keys.Replace(t.Context(), func(*SAMLSigningKey) (SAMLSigningKey, error) { return SAMLSigningKey{Pair: first}, nil }))
	})
}
