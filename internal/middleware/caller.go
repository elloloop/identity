package middleware

import (
	"net/http"
	"strings"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/service"
)

// CallerMiddleware looks at the bearer token of every call of the contract and puts what it found in its context. It
// refuses nobody: the gate says who may call what, and a token that counts for nothing does so there.
//
// At every other address a token is of another kind: that of an app, a program or a company's directory. Whoever answers
// there looks at it. Here it would only leave a line that says somebody was refused, and nobody was.
//
// The X-Authenticated headers are this server's own word to its handlers. Those a client sends are taken off, and they
// are set for a good token alone.
func CallerMiddleware(tokens Tokens) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clearAuthHeaders(r)
			if !strings.HasPrefix(r.URL.Path, callsAt) {
				next.ServeHTTP(w, r)
				return
			}
			var projectID string
			if scope := service.ProjectScopeFromContext(r.Context()); scope != nil {
				projectID = scope.ProjectID
			}
			found := tokens.Verify(r.Context(), extractBearerToken(r), projectID, r.URL.Path)
			ctx := WithVerified(r.Context(), found)
			r = r.WithContext(ctx)
			// A token to pick a tenant with says who somebody is and opens nothing yet.
			if found.Claims != nil && found.Claims.Purpose == "" {
				setAuthHeaders(r, found.Claims)
				observability.RecordVerifiedJWTCaller(ctx, found.Claims)
			}
			next.ServeHTTP(w, r)
		})
	}
}
