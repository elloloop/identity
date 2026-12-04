package oauth

import "context"

// promptKey is the context key WithPrompt stores a prompt under.
type promptKey struct{}

// WithPrompt returns ctx asking the authorization request an Exchanger builds
// to carry prompt as the OAuth `prompt` parameter, in place of the Exchanger's
// own. It lets one shared client, the server's, show each project's users the
// prompt that project chose. An empty prompt leaves the Exchanger's own.
func WithPrompt(ctx context.Context, prompt string) context.Context {
	if prompt == "" {
		return ctx
	}
	return context.WithValue(ctx, promptKey{}, prompt)
}

// promptFor is the prompt an authorization request sends: the one ctx carries,
// else the Exchanger's own.
func promptFor(ctx context.Context, own string) string {
	if prompt, ok := ctx.Value(promptKey{}).(string); ok && prompt != "" {
		return prompt
	}
	return own
}
