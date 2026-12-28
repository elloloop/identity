package service

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	machineKind    = "machine-under-test"
	machinePublic  = "pk-acme"
	machineSecret  = "s3cret.with.dots"
	machineProject = "acme"
)

func machineStore(revoked bool) *fakeControlPlaneStore {
	f := newFakeControlPlaneStore()
	f.credentials["c1"] = &AdminProjectCredential{
		ID: "c1", ProjectID: machineProject, Kind: machineKind, PublicID: machinePublic,
		SecretHash: sha256Hex(machineSecret), Revoked: revoked,
	}
	return f
}

func TestCheckProjectCredential(t *testing.T) {
	for name, tc := range map[string]struct {
		revoked               bool
		kind, public, secret  string
		found                 bool
		reason                string
		suspendsTheProjectToo bool
	}{
		"the right key":         {kind: machineKind, public: machinePublic, secret: machineSecret, found: true},
		"a key nobody has":      {kind: machineKind, public: "pk-other", secret: machineSecret},
		"a key of another kind": {kind: "another-kind", public: machinePublic, secret: machineSecret},
		"a key of a suspended one": {
			kind: machineKind, public: machinePublic, secret: machineSecret, suspendsTheProjectToo: true,
		},
		"a wrong secret": {
			kind: machineKind, public: machinePublic, secret: "wrong",
			found: true, reason: credentialRefusedSecretMismatch,
		},
		"a revoked key": {
			revoked: true, kind: machineKind, public: machinePublic, secret: machineSecret,
			found: true, reason: credentialRefusedRevoked,
		},
		"a wrong secret of a revoked key": {
			revoked: true, kind: machineKind, public: machinePublic, secret: "wrong",
			found: true, reason: credentialRefusedSecretMismatch,
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := machineStore(tc.revoked)
			if tc.suspendsTheProjectToo {
				store.suspended = map[string]bool{machineProject: true}
			}
			cred, reason, err := checkProjectCredential(context.Background(), store, tc.kind, tc.public, tc.secret)
			require.NoError(t, err)
			assert.Equal(t, tc.reason, reason)
			if !tc.found {
				assert.Nil(t, cred)
				return
			}
			require.NotNil(t, cred)
			assert.Equal(t, machineProject, cred.ProjectID, "a refusal is recorded under the key's project")
		})
	}
}

func TestCheckProjectCredentialSaysWhenTheStoreFails(t *testing.T) {
	store := machineStore(false)
	store.lookupErr = errors.New("the database is away")
	cred, reason, err := checkProjectCredential(context.Background(), store, machineKind, machinePublic, machineSecret)
	require.ErrorIs(t, err, store.lookupErr)
	assert.Nil(t, cred)
	assert.Empty(t, reason)
}

func TestVerifyMachineCredential(t *testing.T) {
	ctx := context.Background()
	whole := machinePublic + rawKeySeparator + machineSecret

	cred, ok := VerifyMachineCredential(ctx, machineStore(false), machineKind, whole)
	require.True(t, ok, "the secret is all that follows the first dot")
	assert.Equal(t, machineProject, cred.ProjectID)

	for name, presented := range map[string]string{
		"nothing":        "",
		"no separator":   machinePublic,
		"no public id":   rawKeySeparator + machineSecret,
		"no secret":      machinePublic + rawKeySeparator,
		"a wrong secret": machinePublic + rawKeySeparator + "wrong",
		"an unknown key": "pk-other" + rawKeySeparator + machineSecret,
	} {
		cred, ok := VerifyMachineCredential(ctx, machineStore(false), machineKind, presented)
		assert.False(t, ok, name)
		assert.Nil(t, cred, name)
	}

	for name, store := range map[string]DirectoryCredentialStore{
		"no store":      nil,
		"a revoked key": machineStore(true),
		"a store that fails": &fakeControlPlaneStore{
			lookupErr: errors.New("the database is away"),
		},
	} {
		cred, ok := VerifyMachineCredential(ctx, store, machineKind, whole)
		assert.False(t, ok, name)
		assert.Nil(t, cred, name)
	}
}
