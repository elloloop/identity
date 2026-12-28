package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identityv1 "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
)

// spent is a limit that is used up, and starts anew in a minute.
type spent struct{}

func (spent) Allow(string, time.Time) bool            { return false }
func (spent) AllowWithin(string, int, time.Time) bool { return false }
func (spent) Window() time.Duration                   { return time.Minute }

// refusesAll lets nothing through, as each middleware does that stands in front of the gate.
func refusesAll(http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeConnectError(w, r, http.StatusUnauthorized, connect.CodeUnauthenticated, "invalid project key")
	})
}

// refusesTooMany lets nothing of one network through, which the middleware before it wrote down.
func refusesTooMany(next http.Handler) http.Handler {
	limited := RateLimitMiddleware([]PathLimit{{PathPrefix: callsAt, Limiter: spent{}}}, time.Now, zap.NewNop())(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(ClientIPHeader, "198.51.100.1")
		limited.ServeHTTP(w, r)
	})
}

// TestARefusalInFrontOfTheGate sends one call by each protocol a client may speak. All of them hear the same code and
// the same words, as they would from the call's own handler.
func TestARefusalInFrontOfTheGate(t *testing.T) {
	t.Parallel()
	for name, front := range map[string]struct {
		wrap  func(http.Handler) http.Handler
		code  connect.Code
		words string
		after string
	}{
		"a key nobody has":      {wrap: refusesAll, code: connect.CodeUnauthenticated, words: "invalid project key"},
		"a handler that panics": {wrap: RecoverMiddleware(zap.NewNop()), code: connect.CodeInternal, words: "internal error"},
		"too many calls": {
			wrap: refusesTooMany,
			code: connect.CodeResourceExhausted, words: "rate limit exceeded", after: "60",
		},
	} {
		server := httptest.NewUnstartedServer(front.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("a fault of the test's own")
		})))
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		for protocol, options := range map[string][]connect.ClientOption{
			"Connect":          nil,
			"Connect in JSON":  {connect.WithProtoJSON()},
			"gRPC":             {connect.WithGRPC()},
			"gRPC-Web":         {connect.WithGRPCWeb()},
			"gRPC-Web in JSON": {connect.WithGRPCWeb(), connect.WithProtoJSON()},
		} {
			t.Run(name+" over "+protocol, func(t *testing.T) {
				t.Parallel()
				client := identityv1connect.NewIdentityServiceClient(server.Client(), server.URL, options...)
				_, err := client.GetCurrentUser(t.Context(), connect.NewRequest(&identityv1.GetCurrentUserRequest{}))
				var refused *connect.Error
				require.True(t, errors.As(err, &refused), "%v", err)
				assert.Equal(t, front.code, refused.Code())
				assert.Equal(t, front.words, refused.Message())
				assert.Equal(t, front.after, refused.Meta().Get("Retry-After"))
			})
		}
	}
}

// TestARefusedPage asks for a page, which no client of the contract reads. It is answered in JSON and by its status.
func TestARefusedPage(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/oauth/start/google", "/identity.v1.IdentityService", "/"} {
		answer := httptest.NewRecorder()
		refusesAll(nil).ServeHTTP(answer, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusUnauthorized, answer.Code, path)
		assert.JSONEq(t, `{"code":"unauthenticated","message":"invalid project key"}`, answer.Body.String(), path)
	}
}
