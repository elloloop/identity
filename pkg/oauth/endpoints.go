package oauth

import "cmp"

// Endpoint is where one provider is reached. An empty field is the provider's own address, so the zero value is the
// provider as everybody knows it. Whoever runs this server behind a mirror of a provider, or a test with providers of
// its own, sets what differs.
type Endpoint struct {
	Authorization, Token, Keys, User, UserMail string
	// Issuer is what the provider's tokens name. Microsoft's holds %s where the directory's id goes.
	Issuer string
}

// Endpoints is where each provider is reached. The zero value is the providers themselves.
type Endpoints struct{ Google, Apple, Microsoft, GitHub, X Endpoint }

// OnGoogle returns the configuration with these addresses wherever it names none itself.
func (e Endpoints) OnGoogle(c GoogleConfig) GoogleConfig {
	c.AuthorizationURL = cmp.Or(c.AuthorizationURL, e.Google.Authorization)
	c.TokenURL = cmp.Or(c.TokenURL, e.Google.Token)
	c.JWKSURL = cmp.Or(c.JWKSURL, e.Google.Keys)
	c.Issuer = cmp.Or(c.Issuer, e.Google.Issuer)
	return c
}

// OnApple is OnGoogle for Apple.
func (e Endpoints) OnApple(c AppleConfig) AppleConfig {
	c.AuthorizationURL = cmp.Or(c.AuthorizationURL, e.Apple.Authorization)
	c.TokenURL = cmp.Or(c.TokenURL, e.Apple.Token)
	c.JWKSURL = cmp.Or(c.JWKSURL, e.Apple.Keys)
	c.Issuer = cmp.Or(c.Issuer, e.Apple.Issuer)
	return c
}

// OnMicrosoft is OnGoogle for Microsoft.
func (e Endpoints) OnMicrosoft(c MicrosoftConfig) MicrosoftConfig {
	c.AuthorizationURL = cmp.Or(c.AuthorizationURL, e.Microsoft.Authorization)
	c.TokenURL = cmp.Or(c.TokenURL, e.Microsoft.Token)
	c.JWKSURL = cmp.Or(c.JWKSURL, e.Microsoft.Keys)
	c.IssuerFormat = cmp.Or(c.IssuerFormat, e.Microsoft.Issuer)
	return c
}

// OnGitHub is OnGoogle for GitHub.
func (e Endpoints) OnGitHub(c GitHubConfig) GitHubConfig {
	c.AuthorizationURL = cmp.Or(c.AuthorizationURL, e.GitHub.Authorization)
	c.TokenURL = cmp.Or(c.TokenURL, e.GitHub.Token)
	c.UserURL = cmp.Or(c.UserURL, e.GitHub.User)
	c.UserMailURL = cmp.Or(c.UserMailURL, e.GitHub.UserMail)
	return c
}

// OnX is OnGoogle for X.
func (e Endpoints) OnX(c XConfig) XConfig {
	c.AuthorizationURL = cmp.Or(c.AuthorizationURL, e.X.Authorization)
	c.TokenURL = cmp.Or(c.TokenURL, e.X.Token)
	c.UserURL = cmp.Or(c.UserURL, e.X.User)
	return c
}

// OnNative is OnGoogle for the check of tokens that an app's own software got from a provider.
func (e Endpoints) OnNative(c NativeVerifierConfig) NativeVerifierConfig {
	c.GoogleJWKSURL = cmp.Or(c.GoogleJWKSURL, e.Google.Keys)
	c.AppleJWKSURL = cmp.Or(c.AppleJWKSURL, e.Apple.Keys)
	c.MicrosoftJWKSURL = cmp.Or(c.MicrosoftJWKSURL, e.Microsoft.Keys)
	c.GoogleIssuer = cmp.Or(c.GoogleIssuer, e.Google.Issuer)
	c.AppleIssuer = cmp.Or(c.AppleIssuer, e.Apple.Issuer)
	return c
}
