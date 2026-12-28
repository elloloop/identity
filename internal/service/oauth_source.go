package service

import (
	"context"
	"fmt"
	"slices"

	"github.com/elloloop/identity/pkg/oauth"
)

// The values oauth.<provider>.prompt takes: the OAuth `prompt` a project asks
// the providers that read one (Google and Microsoft) to show its users. The
// values that sign nobody in (none) or add a step the sign-in flow cannot
// finish are not offered. Empty sends the client's own: none for the project's
// own client, the server's GATEWAY_OAUTH_PROMPT for the server's.
const (
	// OAuthPromptSelectAccount always shows the provider's account chooser.
	OAuthPromptSelectAccount = "select_account"
	// OAuthPromptLogin makes the user sign in to the provider again.
	OAuthPromptLogin = "login"
	// OAuthPromptConsent shows the consent screen again.
	OAuthPromptConsent = "consent"
)

// oauthPrompts are the values a project's prompt setting takes.
var oauthPrompts = []string{OAuthPromptSelectAccount, OAuthPromptLogin, OAuthPromptConsent}

// addOAuthSourceSettings describes every provider's source setting, one
// description for all of them, named for the provider.
func addOAuthSourceSettings(meta map[string]projectSettingMeta) {
	for _, provider := range oauthProviderKeys {
		meta["oauth."+provider+".source"] = projectSettingMeta{
			description: "Whose client signs the project's users in through " + provider + ". " +
				IntegrationSourceProject + ": the client in this block, which must be complete (Google, Microsoft and Apple also take native_audiences alone, for native sign-in only). " +
				IntegrationSourceHostDefault + ": the server's own client for it, shared with every project that chose it, and the block then needs no client of its own; the operator assigns it, and owners cannot, since oauth is above the owner ceiling. " +
				IntegrationSourceNone + ": " + provider + " is off for the project, native sign-in included. " +
				"Empty is the project's own client when this block configures one, and otherwise none, except for the default project, which is the server's own and uses the server's client. " +
				"A project never uses the server's client unless this says " + IntegrationSourceHostDefault + ".",
			allowedValues: integrationSources,
		}
	}
}

// validateOAuthSource holds a provider block's source and prompt to the values
// they take. path names the block in the refusal ("oauth.google").
func validateOAuthSource(path, source, prompt string) error {
	if err := validateIntegrationSource(path+".source", source); err != nil {
		return err
	}
	if prompt != "" && !slices.Contains(oauthPrompts, prompt) {
		return fmt.Errorf("%w: %s.prompt %q is not one of %v", ErrInvalidArgument, path, prompt, oauthPrompts)
	}
	return nil
}

// oauthBlockNeedsNoClient reports whether a block with this source may name no
// client of its own: it uses the server's client, or none at all.
func oauthBlockNeedsNoClient(source string) bool {
	return source == IntegrationSourceHostDefault || source == IntegrationSourceNone
}

// declaredSource is the source a configured provider block states, or empty.
// raw is a provider block as ProjectOAuthConfig.provider returns it.
func declaredSource(raw any) string {
	switch b := raw.(type) {
	case *ProjectOAuthGoogle:
		return b.Source
	case *ProjectOAuthMicrosoft:
		return b.Source
	case *ProjectOAuthApple:
		return b.Source
	case *ProjectOAuthGitHub:
		return b.Source
	case *ProjectOAuthOIDC:
		return b.Source
	case *ProjectOAuthX:
		return b.Source
	}
	return ""
}

// namesClient reports whether a configured provider block names a client of the
// project's for the hosted flow. raw is as for declaredSource.
func namesClient(raw any) bool {
	switch b := raw.(type) {
	case *ProjectOAuthGoogle:
		return b.ClientID != ""
	case *ProjectOAuthMicrosoft:
		return b.ClientID != ""
	case *ProjectOAuthApple:
		return b.ClientID != ""
	case *ProjectOAuthGitHub:
		return b.ClientID != ""
	case *ProjectOAuthOIDC:
		return b.ClientID != ""
	case *ProjectOAuthX:
		return b.ClientID != ""
	}
	return false
}

// prompt is the prompt the project asks provider's sign-in to show, or empty.
// Only Google and Microsoft read one.
func (c ProjectOAuthConfig) prompt(provider string) string {
	switch provider {
	case oauthProviderGoogle:
		if c.Google != nil {
			return c.Google.Prompt
		}
	case oauthProviderMicrosoft:
		if c.Microsoft != nil {
			return c.Microsoft.Prompt
		}
	}
	return ""
}

// WithPrompt adds to ctx what the request's project asks provider's page to
// show, such as the choice of an account. It returns ctx unchanged when the
// project asks for nothing.
func (r *OAuthResolver) WithPrompt(ctx context.Context, provider string) context.Context {
	return withPrompt(ctx, provider)
}

// withPrompt returns ctx carrying the prompt the request's project asks
// provider's sign-in to show, for the exchanger to send in place of its own.
// It returns ctx unchanged when the project asks for none.
func withPrompt(ctx context.Context, provider string) context.Context {
	scope := ProjectScopeFromContext(ctx)
	if scope == nil {
		return ctx
	}
	prompt := scope.OAuth.prompt(provider)
	if prompt == "" {
		return ctx
	}
	return oauth.WithPrompt(ctx, prompt)
}
