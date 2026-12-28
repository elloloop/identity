package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProjectOIDCProviderConfig_Bounds(t *testing.T) {
	require.NoError(t, ProjectOIDCProviderConfig{}.validate())
	require.NoError(t, ProjectOIDCProviderConfig{Enabled: true, SignInMaxAgeSeconds: 60, MaxAccessTokenSeconds: 86400}.validate())
	require.ErrorIs(t, ProjectOIDCProviderConfig{SignInMaxAgeSeconds: 59}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{SignInMaxAgeSeconds: 3601}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{MaxAccessTokenSeconds: 59}.validate(), ErrInvalidArgument)
	require.ErrorIs(t, ProjectOIDCProviderConfig{MaxAccessTokenSeconds: 86401}.validate(), ErrInvalidArgument)
	_, err := ParseProjectConfig(`{"oidc_provider":{"enabled":true,"sign_in_max_age_seconds":5}}`)
	require.ErrorIs(t, err, ErrInvalidArgument, "the project parser holds the section to its bounds")
}
