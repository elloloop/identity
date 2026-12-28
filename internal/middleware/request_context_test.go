package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
)

// requestAsked sends a request of a project through a step and returns the answer, and the request as the next handler
// got it, or nil where it got none.
func requestAsked(t *testing.T, step func(http.Handler) http.Handler, scope *service.ProjectScope) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	var got *http.Request
	r := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	if scope != nil {
		r = r.WithContext(service.WithProjectScope(r.Context(), scope))
	}
	answer := httptest.NewRecorder()
	step(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r })).ServeHTTP(answer, r)
	return answer, got
}

func TestRequestProject(t *testing.T) {
	t.Parallel()
	acme := identity.Project{ID: "acme", Look: identity.ProjectLook{Name: "Acme"}}
	with := func(ctx context.Context, projectID string) (context.Context, error) {
		switch projectID {
		case acme.ID:
			return identity.WithProject(ctx, acme), nil
		case "locked":
			return nil, errors.New("reading the settings of a project: the table is locked")
		case "odd":
			return nil, identity.Refuse(connect.CodeInternal, refusal.ProjectUnknown, "Something else.")
		default:
			return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
		}
	}

	t.Run("a project that is there", func(t *testing.T) {
		t.Parallel()
		answer, got := requestAsked(t, RequestProject(with, zap.NewNop()), &service.ProjectScope{ProjectID: "acme"})
		require.NotNil(t, got)
		assert.Equal(t, acme, identity.ProjectOf(got.Context()))
		assert.Equal(t, "acme", service.ProjectScopeFromContext(got.Context()).ProjectID)
		assert.Equal(t, http.StatusOK, answer.Code)
	})

	unknown := `{"code":"not_found","message":"There is no such product."}`
	unavailable := `{"code":"unavailable","message":"project resolution failed"}`
	for name, tc := range map[string]struct {
		scope  *service.ProjectScope
		status int
		body   string
		says   int // lines in the log
	}{
		"of nobody": {status: http.StatusNotFound, body: unknown},
		"of a project that is not there": {
			scope: &service.ProjectScope{ProjectID: "beta"}, status: http.StatusNotFound, body: unknown,
		},
		"while the settings cannot be read": {
			scope: &service.ProjectScope{ProjectID: "locked"}, status: http.StatusServiceUnavailable, body: unavailable, says: 1,
		},
		"refused for a reason nobody expects": {
			scope: &service.ProjectScope{ProjectID: "odd"}, status: http.StatusServiceUnavailable, body: unavailable, says: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			core, lines := observer.New(zapcore.DebugLevel)
			answer, got := requestAsked(t, RequestProject(with, zap.New(core)), tc.scope)
			assert.Nil(t, got, "no page and no call runs without a project")
			assert.Equal(t, tc.status, answer.Code)
			assert.Equal(t, tc.body, answer.Body.String())
			assert.Equal(t, tc.says, lines.FilterMessage("project_settings_unavailable").Len())
			assert.Equal(t, tc.says, lines.Len())
		})
	}
}

func TestRequestProjectIsReadByAClient(t *testing.T) {
	t.Parallel()
	nobodys := RequestProject(func(context.Context, string) (context.Context, error) {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}, zap.NewNop())
	server := httptest.NewServer(nobodys(http.NotFoundHandler()))
	t.Cleanup(server.Close)

	client := identityv1connect.NewIdentityServiceClient(server.Client(), server.URL)
	_, err := client.GetLook(t.Context(), connect.NewRequest(&identitypb.GetLookRequest{}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), "and not a call that does not exist")
	assert.ErrorContains(t, err, "There is no such product.")
}

func TestCallerNetwork(t *testing.T) {
	t.Parallel()
	step := func(next http.Handler) http.Handler { return ClientIPMiddleware(nil)(CallerNetwork(next)) }
	_, got := requestAsked(t, step, nil)
	require.NotNil(t, got)
	assert.Equal(t, identity.Caller{Network: "192.0.2.1"}, identity.CallerOf(got.Context()), "httptest asks from there")
}
