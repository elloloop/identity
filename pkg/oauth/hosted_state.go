package oauth

import (
	"strings"
)

// projectKeyStateSeparator stands between the project key and the sealed state
// in the state a provider sends back. Sealed state is base64url, so it never
// holds a ':', while a project key may: the last one is the boundary.
const projectKeyStateSeparator = ':'

// JoinProjectKeyState prefixes the signed hosted state token with the
// plaintext project key that routed the request, producing the composite
// OAuth `state` value the central-hub flow sends to the provider. An empty
// key returns the token unchanged (the default-project flow carries no
// prefix).
func JoinProjectKeyState(projectKey, stateToken string) string {
	if projectKey == "" {
		return stateToken
	}
	return projectKey + string(projectKeyStateSeparator) + stateToken
}

// SplitProjectKeyState splits a composite OAuth `state` back into its
// plaintext project-key prefix and the signed hosted state token. A state
// with no separator is a bare token (projectKey == ""). It is the single
// inverse of JoinProjectKeyState — no other code may parse this format.
func SplitProjectKeyState(state string) (projectKey, stateToken string) {
	if idx := strings.LastIndexByte(state, byte(projectKeyStateSeparator)); idx >= 0 {
		return state[:idx], state[idx+1:]
	}
	return "", state
}
