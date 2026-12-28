package connect

import (
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// The Play service-account key goes in as it is and never comes back out, nor is it kept in the clear. A write that
// names one platform leaves the other alone.
func TestAdminProjectAssuranceRPCs(t *testing.T) {
	svc, store := newAdminControlSvc()
	client := startAdminServer(t, svc)
	const key = `{"client_email":"play@acme.example","private_key":"plain-private-key"}`
	set := func(config *identitypb.ProjectAssuranceConfig) *identitypb.ProjectAssuranceConfig {
		res, err := client.AdminSetProjectAssurance(t.Context(), connect.NewRequest(
			&identitypb.AdminSetProjectAssuranceRequest{ProjectId: "acme", Config: config}))
		require.NoError(t, err)
		return res.Msg.GetConfig()
	}

	got := set(&identitypb.ProjectAssuranceConfig{
		IosTeamId: "TEAM123456", IosBundleId: "com.acme.app", IosEnv: "production",
		AndroidPackageName: "com.acme.app", AndroidCertSha256Digests: []string{"ZGlnZXN0"},
		AndroidServiceAccountKey: key,
	})
	assert.True(t, got.GetHasServiceAccountKey())
	assert.Empty(t, got.GetAndroidServiceAccountKey())
	assert.NotContains(t, store.configs["acme"], "plain-private-key")

	read, err := client.AdminGetProjectAssurance(t.Context(), connect.NewRequest(
		&identitypb.AdminGetProjectAssuranceRequest{ProjectId: "acme"}))
	require.NoError(t, err)
	kept := read.Msg.GetConfig()
	assert.True(t, kept.GetHasServiceAccountKey())
	assert.Empty(t, kept.GetAndroidServiceAccountKey())
	assert.Equal(t, "TEAM123456", kept.GetIosTeamId())
	assert.Equal(t, "com.acme.app", kept.GetIosBundleId())
	assert.Equal(t, "production", kept.GetIosEnv())
	assert.Equal(t, "com.acme.app", kept.GetAndroidPackageName())
	assert.Equal(t, []string{"ZGlnZXN0"}, kept.GetAndroidCertSha256Digests())

	renamed := set(&identitypb.ProjectAssuranceConfig{IosTeamId: "TEAM123456", IosBundleId: "com.acme.renamed"})
	assert.True(t, renamed.GetHasServiceAccountKey())
	assert.Equal(t, "com.acme.app", renamed.GetAndroidPackageName())

	assert.True(t, set(nil).GetHasServiceAccountKey(), "no config changes nothing")

	noAndroid := set(&identitypb.ProjectAssuranceConfig{ClearAndroid: true})
	assert.False(t, noAndroid.GetHasServiceAccountKey())
	assert.Empty(t, noAndroid.GetAndroidPackageName())
	assert.Equal(t, "com.acme.renamed", noAndroid.GetIosBundleId())

	assert.Empty(t, set(&identitypb.ProjectAssuranceConfig{ClearIos: true}).GetIosBundleId())
}

func TestAdminProjectAssuranceRPCsAreTheOperators(t *testing.T) {
	svc, store := newAdminControlSvc()
	for name, tc := range map[string]struct {
		client func() error
		code   connect.Code
	}{
		"a write by somebody else": {code: connect.CodePermissionDenied, client: func() error {
			_, err := startAdminServerFor(t, svc, somebody).AdminSetProjectAssurance(t.Context(), connect.NewRequest(
				&identitypb.AdminSetProjectAssuranceRequest{
					ProjectId: "acme", Config: &identitypb.ProjectAssuranceConfig{ClearIos: true},
				}))
			return err
		}},
		"a read by somebody else": {code: connect.CodePermissionDenied, client: func() error {
			_, err := startAdminServerFor(t, svc, somebody).AdminGetProjectAssurance(t.Context(), connect.NewRequest(
				&identitypb.AdminGetProjectAssuranceRequest{ProjectId: "acme"}))
			return err
		}},
		"a write with no control plane": {code: connect.CodeUnimplemented, client: func() error {
			_, err := startAdminServer(t, nil).AdminSetProjectAssurance(t.Context(), connect.NewRequest(
				&identitypb.AdminSetProjectAssuranceRequest{ProjectId: "acme"}))
			return err
		}},
		"a read with no control plane": {code: connect.CodeUnimplemented, client: func() error {
			_, err := startAdminServer(t, nil).AdminGetProjectAssurance(t.Context(), connect.NewRequest(
				&identitypb.AdminGetProjectAssuranceRequest{ProjectId: "acme"}))
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) { requireCode(t, tc.client(), tc.code) })
	}
	assert.Empty(t, store.configs, "a refused write keeps nothing")
}
