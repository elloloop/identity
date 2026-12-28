package jwt

import "context"

// LogoutTokenType is the type in the header of the word to an app that a session ended. An id token has another one,
// so no app takes this for a sign-in.
const LogoutTokenType = "logout+jwt" //nolint:gosec // G101: the type of a token, not a token.

// LogoutTokenSigner signs that word. A server needs it once it serves apps that are told.
type LogoutTokenSigner interface {
	SignLogoutToken(ctx context.Context, claims map[string]any) (string, error)
}
