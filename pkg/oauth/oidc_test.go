package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchOIDCDiscoveryKinds(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]http.HandlerFunc{
		"no host":                  nil,
		"the answer breaks off":    providerBreaksOff,
		"404":                      http.NotFound,
		"no JSON":                  rawHandler(200, "text/html", []byte("<html>")),
		"without a token address":  jsonHandler(map[string]any{"jwks_uri": "https://provider.example/keys"}),
		"without keys":             jsonHandler(map[string]any{"token_endpoint": "https://provider.example/token"}),
		"with an address of blank": jsonHandler(map[string]any{"token_endpoint": " ", "jwks_uri": " "}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url := providerStopped(t)
			if answer != nil {
				srv := httptest.NewServer(answer)
				t.Cleanup(srv.Close)
				url = srv.URL
			}
			doc, err := fetchOIDCDiscovery(context.Background(), http.DefaultClient, url)
			assert.Nil(t, doc)
			require.ErrorIs(t, err, ErrCodeExchangeFailed)
			assert.ErrorIs(t, err, ErrUnreachable)
		})
	}
}

func TestOIDCUserInfoFill(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	info := func(verified *bool) *oidcUserInfo {
		return &oidcUserInfo{
			Email: " Alice@Acme.example ", EmailVerified: verified,
			Name: " Alice ", PreferredUsername: "alice7", Picture: "https://pictures.example/alice.png",
		}
	}
	all := Identity{Email: "alice@acme.example", EmailVerified: true, Name: "Alice", AvatarURL: "https://pictures.example/alice.png"}
	unverified := all
	unverified.EmailVerified = false
	username := info(&yes)
	username.Name = " "
	known := all
	known.Name = "alice7"
	own := Identity{Email: "a@beta.example", Name: "A", AvatarURL: "https://pictures.example/a.png"}

	for name, c := range map[string]struct {
		info        *oidcUserInfo
		token, want Identity
	}{
		"everything":                       {info(&yes), Identity{}, all},
		"an address said to be unverified": {info(&no), Identity{}, unverified},
		"an address without a flag":        {info(nil), Identity{}, unverified},
		"a flag of the token about no address does not count": {
			info(nil), Identity{EmailVerified: true}, unverified,
		},
		"the user name where there is no name":              {username, Identity{}, known},
		"what the token said stays, its flag with it":       {info(&yes), own, own},
		"nothing leaves everything as the token had it":     {&oidcUserInfo{}, own, own},
		"a flag without an address says nothing of another": {&oidcUserInfo{EmailVerified: &yes}, own, own},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := c.token
			c.info.fill(&got)
			assert.Equal(t, c.want, got)
		})
	}
}
