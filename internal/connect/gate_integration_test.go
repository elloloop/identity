package connect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// edgeAddress is what the tokens of the server are for.
const edgeAddress = "https://auth.example.com"

// edgeEndedSessions has one session, which ended.
type edgeEndedSessions struct{ service.Repository }

func (s edgeEndedSessions) WithProject(string) service.Repository { return s }

func (edgeEndedSessions) GetSessionBySid(_ context.Context, sid string) (*service.SessionRecord, error) {
	return &service.SessionRecord{SID: sid, UserID: "alice", RevokedAtMs: 1}, nil
}

// edgeCalls keeps what became of the calls sent to a server.
type edgeCalls struct {
	mu       sync.Mutex
	reached  map[string]bool // The calls that came to their handler.
	outcomes map[string]*observability.RequestOutcome
}

// edgeOpenTo serves the whole contract over HTTP to one project, with handlers that answer nothing. What stands before
// the edge does what a server has there: it says which project was asked, and looks at the token.
func edgeOpenTo(t *testing.T, edge *Edge, tokens middleware.Tokens, project string) (*httptest.Server, *edgeCalls) {
	t.Helper()
	calls := &edgeCalls{reached: map[string]bool{}, outcomes: map[string]*observability.RequestOutcome{}}
	behind := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			calls.mu.Lock()
			calls.reached[shortName(req.Spec().Procedure)] = true
			calls.mu.Unlock()
			return next(ctx, req)
		}
	})
	path, served := identityv1connect.NewIdentityServiceHandler(
		identityv1connect.UnimplementedIdentityServiceHandler{}, connect.WithInterceptors(edge, behind))
	mux := http.NewServeMux()
	mux.Handle(path, middleware.ClientIPMiddleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outcome := &observability.RequestOutcome{}
		calls.mu.Lock()
		calls.outcomes[shortName(r.URL.Path)] = outcome
		calls.mu.Unlock()
		ctx := identity.WithProject(observability.WithRequestOutcome(r.Context(), outcome), identity.Project{ID: project})
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		served.ServeHTTP(w, r.WithContext(middleware.WithVerified(ctx, tokens.Verify(ctx, bearer, project, r.URL.Path))))
	})))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, calls
}

// edgePost sends an empty request to one call, as an app without a client of ours would, and returns the word the
// contract has for the answer.
func edgePost(t *testing.T, server *httptest.Server, call, bearer string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		server.URL+"/"+identityv1connect.IdentityServiceName+"/"+call, strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := server.Client().Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, res.Body.Close()) }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	var answer struct{ Code, Message string }
	require.NoError(t, json.Unmarshal(body, &answer), "%s answered: %s", call, body)
	assert.NotEmpty(t, answer.Message, call)
	return answer.Code
}

func TestNoCallGoesAroundTheEdge(t *testing.T) {
	t.Parallel()
	const (
		project = "a project"
		// It takes the server's own secret, and says so to anybody who comes with a token or with nothing.
		firstAdmin = "CreateFirstPlatformAdmin"
	)
	signer := jwttest.NewSigner(t, "a key")
	signed := func(projectID string, lifetime time.Duration) string {
		token, err := signer.SignAccessToken(t.Context(), *edgeAlice(projectID), lifetime)
		require.NoError(t, err)
		return token
	}
	// The token of a program is good in every other way: this server's key signed it, for this server's own address, and it
	// says all that the token of a session does.
	now := time.Now()
	programs := edgeAlice(project).ClaimsMap(now, time.Hour)
	programs["aud"], programs["client_id"], programs["grant"] = edgeAddress, "a program", "a yes"
	programs["act"] = map[string]any{"sub": "a program"}
	ofProgram, err := signer.SignClaims(t.Context(), programs)
	require.NoError(t, err)
	byItsType, err := signer.SignProgramToken(t.Context(), map[string]any{
		"sub": "alice", "aud": edgeAddress, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)

	for name, c := range map[string]struct {
		bearer string
		code   connect.Code
		reason refusal.Reason
		// everywhere says that the calls that ask nothing are refused too, and the one that takes the server's own secret for
		// this reason and not for its own.
		everywhere bool
	}{
		"a token of a program, by who acts in it": {
			bearer: ofProgram, code: connect.CodeUnauthenticated, reason: refusal.TokenOfAProgram, everywhere: true,
		},
		"a token of a program, by its type": {
			bearer: byItsType, code: connect.CodeUnauthenticated, reason: refusal.TokenOfAProgram, everywhere: true,
		},
		"a token of an app": {
			bearer: "oidca_c2VjcmV0", code: connect.CodeUnauthenticated, reason: refusal.TokenOfAProgram, everywhere: true,
		},
		"no token": {code: connect.CodeUnauthenticated, reason: refusal.MissingBearer},
		"a token that ran out": {
			bearer: signed(project, -time.Hour), code: connect.CodeUnauthenticated, reason: refusal.TokenExpired,
		},
		"a token of another project": {
			bearer: signed("another project", time.Hour), code: connect.CodePermissionDenied, reason: refusal.TokenProjectMismatch,
		},
		"a token of a session that ended": {
			bearer: signed(project, time.Hour), code: connect.CodeUnauthenticated, reason: refusal.SessionRevoked,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEdgeWorld(t, nil, gate.Host{
				ConsoleProjectID: "the console", StaffProjectID: "the staff", AdminSecret: "a long secret",
			})
			server, calls := edgeOpenTo(t, w.Edge, middleware.Tokens{
				Keys: signer, Audience: edgeAddress, Tenants: middleware.TokenTenants{Logger: w.log},
				Sessions: middleware.NewSessionCache(edgeEndedSessions{}, 0, time.Now, nil),
			}, project)

			methods, answers := edgeService().Methods(), map[string]string{}
			require.Positive(t, methods.Len())
			for i := range methods.Len() {
				call := string(methods.Get(i).Name())
				answers[call] = edgePost(t, server, call, c.bearer)
			}
			server.Close() // Whatever a request still had to write is written now.

			whyRefused := map[string]refusal.Reason{}
			for call, answered := range answers {
				rule, ok := identity.Asks[call]
				require.True(t, ok, "%s has no row", call)
				if rule.Ask == identity.AskNothing && !c.everywhere {
					assert.Equal(t, connect.CodeUnimplemented.String(), answered, call)
					assert.True(t, calls.reached[call], "%s asks nothing, and did not come to its handler", call)
					continue
				}
				code, reason := c.code, c.reason
				if call == firstAdmin && !c.everywhere {
					code, reason = connect.CodePermissionDenied, refusal.OperatorSecretWrong
				}
				whyRefused[call] = reason
				assert.Equal(t, code.String(), answered, call)
				assert.False(t, calls.reached[call], "%s came to its handler", call)
				outcome := calls.outcomes[call].Snapshot()
				assert.True(t, outcome.RefusalLogged, "%s was refused, and no line says so", call)
				assert.Equal(t, string(reason), outcome.RefusalCode, call)
			}

			// Of many lines alike in one second not all are kept, so the lines there are have to be right.
			lines := w.logs.FilterMessage(refusal.Message(c.reason)).All()
			assert.NotEmpty(t, lines)
			for _, line := range lines {
				said := line.ContextMap()
				call, ok := said["procedure"].(string)
				reason, known := whyRefused[call]
				if !ok { // Whoever looked at the token wrote it, and knows the call by its path but not what it asks.
					path, _ := said["path"].(string)
					call, reason = shortName(path), c.reason
					_, known = identity.Asks[call]
				}
				require.True(t, known, "a line does not say which call was refused: %v", said)
				assert.Equal(t, string(reason), said["reason"], call)
			}
		})
	}
}
