package middleware

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
)

// RequestProject puts the project of a request, with its settings, in its context. with is how the settings area does
// that. It stands after NewProjectResolver, which says whose request it is, and before every page and every call, so
// that none of them runs without a project.
//
// A request that is nobody's, and one for a project that is suspended, get the same answer: there is no such product.
// The line of the request says so in the log, and no other does, as anybody can ask under any host name.
func RequestProject(
	with func(ctx context.Context, projectID string) (context.Context, error), logger *zap.Logger,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var projectID string
			if scope := service.ProjectScopeFromContext(r.Context()); scope != nil {
				projectID = scope.ProjectID
			}
			ctx, err := with(r.Context(), projectID)
			if refused, is := errors.AsType[*identity.Refusal](err); is && refused.Code == connect.CodeNotFound {
				// A client of the contract reads the code only from an answer that says it is JSON. By the status alone it
				// would take this for a call that does not exist.
				writeJSON(w, http.StatusNotFound, `{"code":"not_found","message":"`+refused.Say+`"}`)
				return
			}
			if err != nil {
				logger.Error("project_settings_unavailable", zap.String("project_id", projectID), zap.Error(err))
				writeConnectError(w, r, http.StatusServiceUnavailable, connect.CodeUnavailable, "project resolution failed")
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// CallerNetwork tells the areas from which network a page is asked for, as they count by it. A call of the contract
// gets the whole of its caller later, at the gate. It stands after ClientIPMiddleware.
func CallerNetwork(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := identity.Caller{Network: ClientIPFromContext(r.Context())}
		next.ServeHTTP(w, r.WithContext(identity.WithCaller(r.Context(), caller)))
	})
}
