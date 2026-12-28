package service

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProjectOIDCProviderConfigValidate(t *testing.T) {
	t.Parallel()
	const page = "https://app.acme.example/apps/ask"
	for name, tc := range map[string]struct {
		section ProjectOIDCProviderConfig
		// refused is the setting a refusal names, or empty where the section is taken.
		refused string
	}{
		"nothing said":                         {},
		"the youngest sign-in":                 {section: ProjectOIDCProviderConfig{SignInMaxAgeSeconds: minOIDCSignInMaxAgeSeconds}},
		"the oldest sign-in":                   {section: ProjectOIDCProviderConfig{SignInMaxAgeSeconds: maxOIDCSignInMaxAgeSeconds}},
		"a sign-in younger than the youngest":  {section: ProjectOIDCProviderConfig{SignInMaxAgeSeconds: minOIDCSignInMaxAgeSeconds - 1}, refused: "oidc_provider.sign_in_max_age_seconds"},
		"a sign-in older than the oldest":      {section: ProjectOIDCProviderConfig{SignInMaxAgeSeconds: maxOIDCSignInMaxAgeSeconds + 1}, refused: "oidc_provider.sign_in_max_age_seconds"},
		"the shortest access token":            {section: ProjectOIDCProviderConfig{MaxAccessTokenSeconds: MinOIDCAccessTokenSeconds}},
		"the longest access token":             {section: ProjectOIDCProviderConfig{MaxAccessTokenSeconds: MaxOIDCAccessTokenSeconds}},
		"a token shorter than the shortest":    {section: ProjectOIDCProviderConfig{MaxAccessTokenSeconds: MinOIDCAccessTokenSeconds - 1}, refused: "oidc_provider.max_access_token_seconds"},
		"a token longer than the longest":      {section: ProjectOIDCProviderConfig{MaxAccessTokenSeconds: MaxOIDCAccessTokenSeconds + 1}, refused: "oidc_provider.max_access_token_seconds"},
		"a page":                               {section: ProjectOIDCProviderConfig{SignInPage: page}},
		"a page with a query of its own":       {section: ProjectOIDCProviderConfig{SignInPage: page + "?theme=dark"}},
		"the longest page":                     {section: ProjectOIDCProviderConfig{SignInPage: page + strings.Repeat("a", maxOIDCSignInPageLen-len(page))}},
		"a page too long":                      {section: ProjectOIDCProviderConfig{SignInPage: page + strings.Repeat("a", maxOIDCSignInPageLen-len(page)+1)}, refused: "oidc_provider.sign_in_page"},
		"a page over http":                     {section: ProjectOIDCProviderConfig{SignInPage: "http://app.acme.example/apps/ask"}, refused: "oidc_provider.sign_in_page"},
		"a page without a host":                {section: ProjectOIDCProviderConfig{SignInPage: "https:///app.acme.example"}, refused: "oidc_provider.sign_in_page"},
		"a page with a port and no host":       {section: ProjectOIDCProviderConfig{SignInPage: "https://:443/app.acme.example"}, refused: "oidc_provider.sign_in_page"},
		"a page that is a path":                {section: ProjectOIDCProviderConfig{SignInPage: "/app.acme.example"}, refused: "oidc_provider.sign_in_page"},
		"a page that is no address":            {section: ProjectOIDCProviderConfig{SignInPage: "https://app.acme.example/%zz"}, refused: "oidc_provider.sign_in_page"},
		"a page with a name and a password":    {section: ProjectOIDCProviderConfig{SignInPage: "https://alice:pass@app.acme.example/"}, refused: "oidc_provider.sign_in_page"},
		"a page with a fragment":               {section: ProjectOIDCProviderConfig{SignInPage: page + "#top"}, refused: "oidc_provider.sign_in_page"},
		"a page with an empty fragment":        {section: ProjectOIDCProviderConfig{SignInPage: page + "#"}, refused: "oidc_provider.sign_in_page"},
		"a page that has a request of its own": {section: ProjectOIDCProviderConfig{SignInPage: page + "?request_id=1"}, refused: "oidc_provider.sign_in_page"},
		"a page with a query that is not read": {section: ProjectOIDCProviderConfig{SignInPage: page + "?a=1;b=2"}, refused: "oidc_provider.sign_in_page"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := tc.section.validate()
			if tc.refused == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.Contains(t, err.Error(), tc.refused)
			assert.NotContains(t, err.Error(), "acme.example", "a refusal does not repeat the address")
		})
	}
}

func TestSignInMaxAge(t *testing.T) {
	t.Parallel()
	assert.Equal(t, 5*time.Minute, ProjectOIDCProviderConfig{}.SignInMaxAge())
	assert.Equal(t, 10*time.Minute, ProjectOIDCProviderConfig{SignInMaxAgeSeconds: 600}.SignInMaxAge())
}

func TestMaxAccessToken(t *testing.T) {
	t.Parallel()
	assert.Equal(t, int64(DefaultOIDCAccessTokenSeconds), ProjectOIDCProviderConfig{}.MaxAccessToken())
	assert.Equal(t, int64(900), ProjectOIDCProviderConfig{MaxAccessTokenSeconds: 900}.MaxAccessToken())
}
