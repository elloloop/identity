package oauth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// endpointsOf are addresses of a mirror that hold name, so that no two providers have the same.
func endpointsOf(name string) Endpoint {
	const host = "https://mirror.example.com/"
	return Endpoint{
		Authorization: host + name + "/authorize", Token: host + name + "/token", Keys: host + name + "/keys",
		User: host + name + "/user", UserMail: host + name + "/user/mail", Issuer: host + name,
	}
}

// endpointsOfAll names an address of its own for everything, so a provider that takes another's is seen.
func endpointsOfAll() Endpoints {
	return Endpoints{
		Google: endpointsOf("google"), Apple: endpointsOf("apple"), Microsoft: endpointsOf("microsoft"),
		GitHub: endpointsOf("github"), X: endpointsOf("x"),
	}
}

func TestEndpointsOnApple(t *testing.T) {
	t.Parallel()
	all := AppleConfig{
		ClientID:         "com.example.web",
		AuthorizationURL: "https://mirror.example.com/apple/authorize",
		TokenURL:         "https://mirror.example.com/apple/token",
		JWKSURL:          "https://mirror.example.com/apple/keys",
		Issuer:           "https://mirror.example.com/apple",
	}
	own := AppleConfig{
		ClientID: "com.example.web", AuthorizationURL: "https://own.example.com/authorize",
		TokenURL: "https://own.example.com/token", JWKSURL: "https://own.example.com/keys", Issuer: "https://own.example.com",
	}
	partly := all
	partly.TokenURL = own.TokenURL

	for name, tc := range map[string]struct {
		endpoints   Endpoints
		given, want AppleConfig
	}{
		"none set leaves the configuration as it is": {Endpoints{}, own, own},
		"none set, and the configuration names none": {Endpoints{}, AppleConfig{ClientID: "com.example.web"}, AppleConfig{ClientID: "com.example.web"}},
		"all four set": {endpointsOfAll(), AppleConfig{ClientID: "com.example.web"}, all},
		"what the configuration names itself wins":    {endpointsOfAll(), own, own},
		"it names one, and the others are the host's": {endpointsOfAll(), AppleConfig{ClientID: "com.example.web", TokenURL: own.TokenURL}, partly},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, tc.endpoints.OnApple(tc.given))
		})
	}
}

func TestEndpointsOnTheOthers(t *testing.T) {
	t.Parallel()
	const host = "https://mirror.example.com/"
	all := endpointsOfAll()

	t.Run("all set", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, GoogleConfig{
			ClientID: "c", AuthorizationURL: host + "google/authorize", TokenURL: host + "google/token",
			JWKSURL: host + "google/keys", Issuer: host + "google",
		}, all.OnGoogle(GoogleConfig{ClientID: "c"}))
		assert.Equal(t, MicrosoftConfig{
			ClientID: "c", AuthorizationURL: host + "microsoft/authorize", TokenURL: host + "microsoft/token",
			JWKSURL: host + "microsoft/keys", IssuerFormat: host + "microsoft",
		}, all.OnMicrosoft(MicrosoftConfig{ClientID: "c"}))
		assert.Equal(t, GitHubConfig{
			ClientID: "c", AuthorizationURL: host + "github/authorize", TokenURL: host + "github/token",
			UserURL: host + "github/user", UserMailURL: host + "github/user/mail",
		}, all.OnGitHub(GitHubConfig{ClientID: "c"}))
		assert.Equal(t, XConfig{
			ClientID: "c", AuthorizationURL: host + "x/authorize", TokenURL: host + "x/token", UserURL: host + "x/user",
		}, all.OnX(XConfig{ClientID: "c"}))
		assert.Equal(t, NativeVerifierConfig{
			GoogleJWKSURL: host + "google/keys", AppleJWKSURL: host + "apple/keys", MicrosoftJWKSURL: host + "microsoft/keys",
			GoogleIssuer: host + "google", AppleIssuer: host + "apple",
		}, all.OnNative(NativeVerifierConfig{}))
	})

	t.Run("none set leaves the configuration as it is", func(t *testing.T) {
		t.Parallel()
		none := Endpoints{}
		assert.Equal(t, GoogleConfig{ClientID: "c"}, none.OnGoogle(GoogleConfig{ClientID: "c"}))
		assert.Equal(t, MicrosoftConfig{ClientID: "c"}, none.OnMicrosoft(MicrosoftConfig{ClientID: "c"}))
		assert.Equal(t, GitHubConfig{ClientID: "c"}, none.OnGitHub(GitHubConfig{ClientID: "c"}))
		assert.Equal(t, XConfig{ClientID: "c"}, none.OnX(XConfig{ClientID: "c"}))
		assert.Equal(t, NativeVerifierConfig{}, none.OnNative(NativeVerifierConfig{}))
	})

	t.Run("what the configuration names itself wins", func(t *testing.T) {
		t.Parallel()
		const own = "https://own.example.com"
		assert.Equal(t, own, all.OnGoogle(GoogleConfig{TokenURL: own}).TokenURL)
		assert.Equal(t, own, all.OnMicrosoft(MicrosoftConfig{IssuerFormat: own}).IssuerFormat)
		assert.Equal(t, own, all.OnGitHub(GitHubConfig{UserMailURL: own}).UserMailURL)
		assert.Equal(t, own, all.OnX(XConfig{UserURL: own}).UserURL)
		assert.Equal(t, own, all.OnNative(NativeVerifierConfig{AppleJWKSURL: own}).AppleJWKSURL)
	})
}
