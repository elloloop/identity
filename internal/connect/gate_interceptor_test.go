package connect

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

// edgeSessions says of every session that the same is missing.
type edgeSessions struct{ missing identity.Missing }

func (s *edgeSessions) Own(context.Context, string, bool) (identity.Missing, error) {
	return s.missing, nil
}

func (s *edgeSessions) Strong(context.Context, string, string) (identity.Missing, error) {
	return s.missing, nil
}

func (s *edgeSessions) Held(context.Context, string) (bool, error) { return true, nil }

// edgeProducts is the project that claimed each product.
type edgeProducts map[string]string

func (p edgeProducts) ProjectOfProduct(_ context.Context, product string) (string, error) {
	return p[product], nil
}

// edgeEvents keeps the lines of the audit list.
type edgeEvents struct {
	identity.Events
	mu    sync.Mutex
	lines []identity.AuditEvent
}

func (e *edgeEvents) Audit(_ context.Context, lines ...identity.AuditEvent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lines = append(e.lines, lines...)
	return nil
}

// edgeScopes adds nothing to what the settings say of a project.
type edgeScopes struct{}

func (edgeScopes) Forget(string) {}

func (edgeScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// edgeWorld is an edge before the real gate and the table of what every call asks.
type edgeWorld struct {
	*Edge
	sessions *edgeSessions
	products edgeProducts
	offers   *edgeOffers
	log      *zap.Logger
	logs     *observer.ObservedLogs
}

func edgeService() protoreflect.ServiceDescriptor {
	return identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService")
}

// newEdgeWorld makes one. Without a database it serves the calls that read nothing to decide.
func newEdgeWorld(t *testing.T, db *store.DB, host gate.Host) *edgeWorld {
	t.Helper()
	names, err := gate.NewNames(edgeService(), identity.Asks)
	require.NoError(t, err)
	meters, err := gate.NewMeters(metricnoop.NewMeterProvider().Meter("edge"))
	require.NoError(t, err)
	core, logs := observer.New(zap.DebugLevel)
	log, events := zap.New(core), &edgeEvents{}
	projects := settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: events, Scopes: edgeScopes{},
		Host: settings.Defaults(), LookFits: func(identity.ProjectLook) error { return nil },
		Record: func(string, string) string { return "" },
	})
	w := &edgeWorld{
		sessions: &edgeSessions{}, products: edgeProducts{}, log: log, logs: logs,
		offers: &edgeOffers{steps: []identity.Step{edgePasswordOrPasskey}},
	}
	w.Edge = NewEdge(EdgeDeps{
		Gate: gate.New(gate.Deps{
			DB: db, Reads: store.NewGateReads(db), PlatformAdmins: store.NewPlatformAdmins(db), Sessions: w.sessions,
			Products: w.products, Projects: projects, Events: events, Asks: identity.Asks, Host: host, Meters: meters, Log: log,
		}),
		Names: names, Projects: projects, Offers: w.offers, Log: log,
	})
	return w
}

// edgeHandler serves two calls, one for anybody who signed in and one for everybody, and keeps the context each ran in.
type edgeHandler struct {
	identityv1connect.UnimplementedIdentityServiceHandler
	ran []context.Context
	err error
}

func (h *edgeHandler) GetCurrentUser(ctx context.Context, _ *connect.Request[identitypb.GetCurrentUserRequest]) (*connect.Response[identitypb.GetCurrentUserResponse], error) {
	h.ran = append(h.ran, ctx)
	return connect.NewResponse(&identitypb.GetCurrentUserResponse{}), h.err
}

func (h *edgeHandler) GetLook(ctx context.Context, _ *connect.Request[identitypb.GetLookRequest]) (*connect.Response[identitypb.GetLookResponse], error) {
	h.ran = append(h.ran, ctx)
	return connect.NewResponse(&identitypb.GetLookResponse{}), h.err
}

// edgeServed serves handler behind the edge over HTTP, to requests of project whose token was looked at already, and
// returns a client for it.
func edgeServed(t *testing.T, edge *Edge, handler identityv1connect.IdentityServiceHandler, project identity.Project, v middleware.Verified) identityv1connect.IdentityServiceClient {
	t.Helper()
	path, served := identityv1connect.NewIdentityServiceHandler(handler, connect.WithInterceptors(edge))
	mux := http.NewServeMux()
	mux.Handle(path, middleware.ClientIPMiddleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := identity.WithProject(r.Context(), project)
		served.ServeHTTP(w, r.WithContext(middleware.WithVerified(ctx, v)))
	})))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	// An edge that a client has leaves its calls alone.
	return identityv1connect.NewIdentityServiceClient(server.Client(), server.URL, connect.WithInterceptors(NewEdge(EdgeDeps{})))
}

func edgeAlice(projectID string) *jwt.Claims {
	return &jwt.Claims{Sub: "alice", SID: "a session", Project: projectID, Opens: jwt.OpensAccount}
}

func TestEdgeWrapUnary(t *testing.T) {
	t.Parallel()
	alice := middleware.Verified{Claims: edgeAlice("a project")}
	for name, c := range map[string]struct {
		v       middleware.Verified
		handler error
		ran     bool
		code    connect.Code // 0 where the call is answered.
		say     string
		detail  proto.Message
	}{
		"one who passes": {v: alice, ran: true},
		"nobody":         {code: connect.CodeUnauthenticated, say: "this call takes a token"},
		"a token that ran out": {
			v: middleware.Verified{Refused: refusal.TokenExpired}, code: connect.CodeUnauthenticated, say: "Invalid or expired access token",
		},
		"a session nobody can read": {
			v:    middleware.Verified{Err: errors.New("the pool is closed")},
			code: connect.CodeUnavailable, say: "who makes the call cannot be checked now; try again",
		},
		"a refusal of the handler": {
			v: alice, ran: true,
			handler: fmt.Errorf("reading: %w", identity.Refuse(connect.CodeFailedPrecondition, refusal.CallerInHold, "not yet").
				With(&identitypb.RecoveryHoldDetails{HoldUntil: 5})),
			code: connect.CodeFailedPrecondition, say: "not yet", detail: &identitypb.RecoveryHoldDetails{HoldUntil: 5},
		},
		"a fault of the handler": {
			v: alice, ran: true, handler: errors.New("connecting as gate:hunter2"), code: connect.CodeInternal, say: "internal error",
		},
		"an answer the handler made": {
			v: alice, ran: true, handler: connect.NewError(connect.CodeAborted, errors.New("send it again")),
			code: connect.CodeAborted, say: "send it again",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler := &edgeHandler{err: c.handler}
			client := edgeServed(t, newEdgeWorld(t, nil, gate.Host{}).Edge, handler, identity.Project{ID: "a project"}, c.v)
			req := connect.NewRequest(&identitypb.GetCurrentUserRequest{})
			req.Header().Set("User-Agent", "An app/1.0")
			_, err := client.GetCurrentUser(t.Context(), req)

			if c.ran {
				require.Len(t, handler.ran, 1)
				caller := identity.CallerOf(handler.ran[0])
				assert.Equal(t, "GetCurrentUser", caller.Procedure)
				assert.Equal(t, "alice", caller.UserID)
				assert.Equal(t, "127.0.0.1", caller.Network)
				assert.Equal(t, "An app/1.0", caller.UserAgent)
				assert.Equal(t, "a project", identity.ProjectOf(handler.ran[0]).ID)
			} else {
				assert.Empty(t, handler.ran)
			}
			if c.code == 0 {
				require.NoError(t, err)
				return
			}
			answer, details := edgeAnswer(t, err)
			assert.Equal(t, c.code, answer.Code())
			assert.Equal(t, c.say, answer.Message())
			if c.detail == nil {
				assert.Empty(t, details)
				return
			}
			require.Len(t, details, 1)
			callsSame(t, c.detail, details[0])
		})
	}
}

// An older app is told what the gate refuses in the words it knows, and a newer one in the gate's own.
func TestEdgeAnswersAnOlderCallInItsWords(t *testing.T) {
	t.Parallel()
	db, in := storetest.New(t)
	project := identity.ProjectOf(in)
	project.Ways.Times.RecoveryHoldDays = 7
	alice, held, began := identity.NewID(), identity.NewID(), time.Now().UnixMilli()
	require.NoError(t, store.NewUsers(db).Insert(in, identity.User{
		ID: alice, Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}))
	address := storetest.Address(in, t, db, alice, "alice@example.com", began)
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := db.Exec(in, sql, append([]any{project.ID}, args...)...)
		require.NoError(t, err)
	}
	exec(`UPDATE identifiers SET use = 'recovery', hold_started_at_ms = $3 WHERE project_id = $1 AND id = $2`, address, began)
	exec(`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms) VALUES ($2, $1, $2, $3, $4)`, held, alice, began)
	exec(`INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms)
		VALUES ($1, $2, 'a', $3, 'email_code', $4)`, held, address, began)
	as := func(sid string, child bool) middleware.Verified {
		return middleware.Verified{Claims: &jwt.Claims{Sub: alice, SID: sid, Project: project.ID, Opens: jwt.OpensAccount, Child: child}}
	}
	older := func(c identityv1connect.IdentityServiceClient) error {
		_, err := c.LinkIdentity(t.Context(), connect.NewRequest(&identitypb.LinkIdentityRequest{}))
		return err
	}
	newer := func(c identityv1connect.IdentityServiceClient) error {
		_, err := c.AddIdentifier(t.Context(), connect.NewRequest(&identitypb.AddIdentifierRequest{}))
		return err
	}
	hold := &identitypb.RecoveryHoldDetails{HoldUntil: began + 7*24*time.Hour.Milliseconds()}

	for name, c := range map[string]struct {
		v      middleware.Verified
		sends  func(identityv1connect.IdentityServiceClient) error
		code   connect.Code
		say    string
		detail proto.Message
	}{
		"in a hold, an older call": {
			as(held, false), older, connect.CodeFailedPrecondition,
			"recovery_hold: a recovery email signed in to this account recently; account security changes are held until the hold ends",
			hold,
		},
		"in a hold, a newer call": {
			as(held, false), newer, connect.CodeFailedPrecondition, "this session changes nothing until its recovery hold ends",
			hold,
		},
		"a step is missing, an older call": {
			as("another session", false), older, connect.CodeFailedPrecondition,
			"reauthentication_required: sign in again to change your recovery settings", nil,
		},
		"a step is missing, a newer call": {
			as("another session", false), newer, connect.CodeFailedPrecondition, "prove more, and send the call again",
			&identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{edgePasswordOrPasskeyProto()}},
		},
		"a child, an older call": {
			as("another session", true), older, connect.CodePermissionDenied, "a guardian of this account decides this", nil,
		},
		"a child, a newer call": {
			as("another session", true), newer, connect.CodePermissionDenied, "a guardian of this account decides this", nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEdgeWorld(t, db, gate.Host{})
			w.sessions.missing = edgeMissing
			answer, details := edgeAnswer(t, c.sends(edgeServed(t, w.Edge, &edgeHandler{}, project, c.v)))
			assert.Equal(t, c.code, answer.Code())
			assert.Equal(t, c.say, answer.Message())
			if c.detail == nil {
				assert.Empty(t, details)
			} else {
				require.Len(t, details, 1)
				callsSame(t, c.detail, details[0])
			}
		})
	}
}

func TestEdgeWrapUnaryOfNoMessage(t *testing.T) {
	t.Parallel()
	w := newEdgeWorld(t, nil, gate.Host{})
	_, err := w.WrapUnary(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
		assert.Fail(t, "a request nobody can read must not run")
		return nil, nil
	})(t.Context(), connect.NewRequest(&struct{}{}))
	answer, _ := edgeAnswer(t, err)
	assert.Equal(t, connect.CodeInternal, answer.Code())
	assert.Len(t, w.logs.FilterMessage("request_error").All(), 1)
}

func TestEdgeServesNoStream(t *testing.T) {
	t.Parallel()
	err := NewEdge(EdgeDeps{}).WrapStreamingHandler(func(context.Context, connect.StreamingHandlerConn) error {
		assert.Fail(t, "no gate stands before a stream, so none may run")
		return nil
	})(t.Context(), nil)
	assert.Equal(t, connect.CodeUnimplemented, connect.CodeOf(err))
}

func TestEdgeAdmit(t *testing.T) {
	t.Parallel()
	db, staff := storetest.New(t)
	console, acme, closed := storetest.Project(t, db), storetest.Project(t, db), storetest.Project(t, db)
	id := func(ctx context.Context) string { return identity.ProjectOf(ctx).ID }
	host := gate.Host{ConsoleProjectID: id(console), StaffProjectID: id(staff)}
	person := func(ctx context.Context) *jwt.Claims {
		t.Helper()
		claims := edgeAlice(id(ctx))
		claims.Sub = identity.NewID()
		require.NoError(t, store.NewUsers(db).Insert(ctx, identity.User{
			ID: claims.Sub, Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
			CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
		}))
		return claims
	}
	exec := func(ctx context.Context, sql string, args ...any) {
		t.Helper()
		_, err := db.Exec(ctx, sql, args...)
		require.NoError(t, err)
	}

	operator, admin, alice := person(staff), person(console), person(acme)
	_, err := store.NewPlatformAdmins(db).Grant(staff, operator.Sub, "", 1)
	require.NoError(t, err)
	for _, project := range []context.Context{acme, closed} {
		exec(project, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, 'admin', 1)`, id(project), admin.Sub)
	}
	exec(closed, `UPDATE projects SET status = 'suspended' WHERE id = $1`, id(closed))
	classifier, digest := "ck_"+id(acme), sha256.Sum256([]byte("a long secret"))
	exec(acme, `INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, created_at_ms)
		VALUES ($2, $1, 'account_classifier', $2, $3, 1)`, id(acme), classifier, hex.EncodeToString(digest[:]))

	settingsOf := func(ctx context.Context) proto.Message {
		return &identitypb.GetProjectSettingsRequest{ProjectId: id(ctx)}
	}
	configOf := func(ctx context.Context) proto.Message {
		return &identitypb.GetProjectConfigRequest{ProjectId: id(ctx)}
	}
	for name, c := range map[string]struct {
		in      context.Context // Of the project the request came to.
		v       middleware.Verified
		call    string
		sent    proto.Message
		key     string
		missing identity.Missing

		reason     refusal.Reason // Why it is refused, or the three after it.
		project    context.Context
		operator   bool
		credential string
	}{
		"a person": {in: acme, v: middleware.Verified{Claims: alice}, call: "GetCurrentUser", sent: &identitypb.GetCurrentUserRequest{}, project: acme},
		"nobody, where nothing is asked": {
			in: acme, call: "GetLook", sent: &identitypb.GetLookRequest{}, project: acme,
		},
		"a token that counts for nothing, where nothing is asked": {
			in: acme, v: middleware.Verified{Refused: refusal.SessionRevoked}, call: "GetLook", sent: &identitypb.GetLookRequest{}, project: acme,
		},
		"a token that counts for nothing": {
			in: acme, v: middleware.Verified{Refused: refusal.SessionRevoked}, call: "GetCurrentUser", sent: &identitypb.GetCurrentUserRequest{},
			reason: refusal.SessionRevoked,
		},
		"a program's token, where nothing is asked": {
			in: acme, v: middleware.Verified{Refused: refusal.TokenOfAProgram}, call: "GetLook", sent: &identitypb.GetLookRequest{},
			reason: refusal.TokenOfAProgram,
		},
		"a program's token beside a credential": {
			in: acme, v: middleware.Verified{Refused: refusal.TokenOfAProgram}, call: "ClassifyAccounts",
			sent: &identitypb.ClassifyAccountsRequest{}, key: classifier + ".a long secret", reason: refusal.TokenOfAProgram,
		},
		"a credential goes on in its own project": {
			in: staff, call: "ClassifyAccounts", sent: &identitypb.ClassifyAccountsRequest{}, key: classifier + ".a long secret",
			project: acme, credential: classifier,
		},
		"a credential beside a token stands alone": {
			in: acme, v: middleware.Verified{Claims: alice}, call: "ClassifyAccounts", sent: &identitypb.ClassifyAccountsRequest{},
			key: classifier + ".a long secret", project: acme, credential: classifier,
		},
		"a wrong credential": {
			in: acme, v: middleware.Verified{Claims: alice}, call: "ClassifyAccounts", sent: &identitypb.ClassifyAccountsRequest{},
			key: classifier + ".another secret", reason: refusal.CredentialRefused,
		},
		"an operator goes on in the project named": {
			in: staff, v: middleware.Verified{Claims: operator}, call: "GetProjectConfig", sent: configOf(acme), project: acme, operator: true,
		},
		"an operator about a suspended project": {
			in: staff, v: middleware.Verified{Claims: operator}, call: "GetProjectConfig", sent: configOf(closed), project: closed, operator: true,
		},
		"an operator about a project nobody has": {
			in: staff, v: middleware.Verified{Claims: operator}, call: "GetProjectConfig",
			sent: &identitypb.GetProjectConfigRequest{ProjectId: "nowhere"}, reason: refusal.ProjectUnknown,
		},
		"an admin goes on in the project named": {
			in: console, v: middleware.Verified{Claims: admin}, call: "GetProjectSettings", sent: settingsOf(acme), project: acme,
		},
		"an admin about a suspended project": {
			in: console, v: middleware.Verified{Claims: admin}, call: "GetProjectSettings", sent: settingsOf(closed), reason: refusal.CallerNotOfProject,
		},
		"two tenants named": {
			in: acme, v: middleware.Verified{Claims: alice}, call: "SetTenantRule",
			sent:   &identitypb.SetTenantRuleRequest{TenantId: "acme", Rule: &identitypb.TenantRule{TenantId: "beta"}},
			reason: refusal.NamedTwo,
		},
		"a step is missing": {
			in: console, v: middleware.Verified{Claims: admin}, call: "GetProjectSettings", sent: settingsOf(acme), missing: edgeMissing,
			reason: refusal.MoreProofNeeded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEdgeWorld(t, db, host)
			w.sessions.missing = c.missing
			header := http.Header{}
			if c.key != "" {
				header.Set(AccountClassifierKeyHeader, c.key)
			}
			ctx, err := w.Admit(middleware.WithVerified(c.in, c.v), "/identity.v1.IdentityService/"+c.call, c.sent, header)

			caller := identity.CallerOf(ctx)
			assert.Equal(t, c.call, caller.Procedure, "whoever answers for the call finds it in the context, refused too")
			if c.reason != "" {
				var refused *identity.Refusal
				require.ErrorAs(t, err, &refused)
				assert.Equal(t, c.reason, refused.Reason)
				assert.Equal(t, c.missing, refused.Missing)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, id(c.project), identity.ProjectOf(ctx).ID)
			assert.Equal(t, c.operator, caller.Operator)
			assert.Equal(t, c.credential, caller.Credential)
			switch {
			case c.credential != "" || c.v.Claims == nil:
				assert.Empty(t, caller.UserID)
			default:
				assert.Equal(t, c.v.Claims.Sub, caller.UserID)
				assert.Equal(t, c.v.Claims.Project, caller.ProjectID)
			}
		})
	}
}

// A call that does the work of a smaller one for many rows asks the gate for each row, as the smaller call.
func TestEdgeAgain(t *testing.T) {
	t.Parallel()
	db, in := storetest.New(t)
	project := identity.ProjectOf(in).ID
	acme, beta, alice, robot := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := db.Exec(in, sql, append([]any{project}, args...)...)
		require.NoError(t, err)
	}
	exec(`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, 'Acme', 'claimed', 1, 1), ($3, $1, 'Beta', 'claimed', 1, 1)`, acme, beta)
	exec(`INSERT INTO users (id, project_id, name, role, status, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES
		($2, $1, 'Alice', 'member', 'active', 'human', '', 1, 1), ($3, $1, 'Robot', 'admin', 'active', 'non_human', $2, 1, 1)`, alice, robot)
	exec(`UPDATE projects SET config_json = '{"non_human_identities": {"allow_admin_roles": true}, "ways": {}, "look": {}}' WHERE id = $1`)
	address := storetest.Address(in, t, db, alice, "alice@acme.example", 1)
	exec(`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $3, $4, $5, 'added', 'admin', '{people}', 'active', 1, 1), ($6, $1, $3, $7, '', 'added', 'admin', '{people}', 'active', 1, 1)`,
		identity.NewID(), acme, alice, address, identity.NewID(), robot)
	digest := sha256.Sum256([]byte("a long secret"))
	exec(`INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, created_at_ms)
		VALUES ($2, $1, 'mail_host', $2, $3, 1)`, "mk_"+project, hex.EncodeToString(digest[:]))

	token := func(userID, kind string) middleware.Verified {
		return middleware.Verified{Claims: &jwt.Claims{
			Sub: userID, SID: "a session", Project: project, Kind: kind, Opens: jwt.OpensAccount,
			Tenant: acme, TenantRole: identity.RoleAdmin, TenantDuties: []string{"people"},
		}}
	}
	many := &identitypb.CreateTenantInvitationsRequest{TenantId: acme}
	row := func(change func(*identitypb.CreateTenantInvitationRequest)) proto.Message {
		one := &identitypb.CreateTenantInvitationRequest{TenantId: acme, Email: "bob@acme.example", Role: identity.RoleMember}
		change(one)
		return one
	}
	person, program := token(alice, ""), token(robot, identity.ClaimNonHuman)
	for name, c := range map[string]struct {
		v      middleware.Verified
		call   string
		sent   proto.Message
		reason refusal.Reason // Empty where the row passes.
	}{
		"a row the smaller call takes": {
			v: person, call: "CreateTenantInvitation", sent: row(func(*identitypb.CreateTenantInvitationRequest) {}),
		},
		"a role above the caller's": {
			v: person, call: "CreateTenantInvitation", reason: refusal.GrantAboveCaller,
			sent: row(func(r *identitypb.CreateTenantInvitationRequest) { r.Role = identity.RoleOwner }),
		},
		"a row about another tenant": {
			v: person, call: "CreateTenantInvitation", reason: refusal.CallerOtherTenant,
			sent: row(func(r *identitypb.CreateTenantInvitationRequest) { r.TenantId = beta }),
		},
		"a field for a person, by a person": {
			v: person, call: "CreateTenantInvitation",
			sent: row(func(r *identitypb.CreateTenantInvitationRequest) { r.Note = "Welcome" }),
		},
		"a field for a person, by a program": {
			v: program, call: "CreateTenantInvitation", reason: refusal.FieldNotCallers,
			sent: row(func(r *identitypb.CreateTenantInvitationRequest) { r.Note = "Welcome" }),
		},
		"a call that wants a fresh proof": {
			v: person, call: "SetTenantMemberRole", reason: refusal.MoreProofNeeded,
			sent: &identitypb.SetTenantMemberRoleRequest{TenantId: acme, UserId: robot, Role: identity.RoleGuest},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEdgeWorld(t, db, gate.Host{})
			ctx, err := w.Admit(middleware.WithVerified(in, c.v), "/identity.v1.IdentityService/CreateTenantInvitations", many, http.Header{})
			require.NoError(t, err)
			w.sessions.missing = edgeMissing

			ctx, err = w.Again(ctx, c.call, c.sent)
			if c.reason == "" {
				require.NoError(t, err)
				assert.Equal(t, c.call, identity.CallerOf(ctx).Procedure)
				assert.Equal(t, c.v.Claims.Sub, identity.CallerOf(ctx).UserID)
				assert.Equal(t, project, identity.ProjectOf(ctx).ID)
				return
			}
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, c.reason, refused.Reason)
			if c.reason == refusal.MoreProofNeeded {
				assert.Equal(t, edgeMissing, refused.Missing)
			}
			assert.Equal(t, "CreateTenantInvitations", identity.CallerOf(ctx).Procedure, "the call that runs is still the one that came")
		})
	}

	// What was taken from the caller between two rows counts for the second.
	t.Run("a caller who lost the role after the first row", func(t *testing.T) {
		t.Parallel()
		carol := identity.NewID()
		exec(`INSERT INTO users (id, project_id, name, role, status, identity_kind, created_at_ms, updated_at_ms)
			VALUES ($2, $1, 'Carol', 'member', 'active', 'human', 1, 1)`, carol)
		exec(`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms)
			VALUES ($2, $1, $3, $4, $5, 'added', 'admin', '{people}', 'active', 1, 1)`,
			identity.NewID(), acme, carol, storetest.Address(in, t, db, carol, "carol@acme.example", 1))
		w := newEdgeWorld(t, db, gate.Host{})
		ctx, err := w.Admit(middleware.WithVerified(in, token(carol, "")), "/identity.v1.IdentityService/CreateTenantInvitations", many, http.Header{})
		require.NoError(t, err)
		one := row(func(*identitypb.CreateTenantInvitationRequest) {})
		_, err = w.Again(ctx, "CreateTenantInvitation", one)
		require.NoError(t, err)
		exec(`UPDATE tenant_memberships SET role = 'member', duties = '{}' WHERE project_id = $1 AND user_id = $2`, carol)
		_, err = w.Again(ctx, "CreateTenantInvitation", one)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, refusal.CallerTenantRole, refused.Reason)
	})

	t.Run("a machine credential", func(t *testing.T) {
		t.Parallel()
		w := newEdgeWorld(t, db, gate.Host{})
		ctx, err := w.Admit(in, "/identity.v1.IdentityService/ListTenantDomains", &identitypb.ListTenantDomainsRequest{TenantId: acme},
			http.Header{MailHostKeyHeader: {"mk_" + project + ".a long secret"}})
		require.NoError(t, err)
		require.Equal(t, "mk_"+project, identity.CallerOf(ctx).Credential)
		_, err = w.Again(ctx, "ListTenantDomains", &identitypb.ListTenantDomainsRequest{TenantId: acme})
		require.ErrorContains(t, err, "asking again about ListTenantDomains")
	})

	t.Run("in a project that is not the token's", func(t *testing.T) {
		t.Parallel()
		w := newEdgeWorld(t, db, gate.Host{})
		ctx, err := w.Admit(middleware.WithVerified(in, person), "/identity.v1.IdentityService/CreateTenantInvitations", many, http.Header{})
		require.NoError(t, err)
		_, err = w.Again(identity.WithProject(ctx, identity.Project{ID: "another"}), "CreateTenantInvitation",
			row(func(*identitypb.CreateTenantInvitationRequest) {}))
		require.ErrorContains(t, err, "asking again about CreateTenantInvitation")
	})

	t.Run("about a call nobody has", func(t *testing.T) {
		t.Parallel()
		w := newEdgeWorld(t, db, gate.Host{})
		ctx, err := w.Admit(middleware.WithVerified(in, person), "/identity.v1.IdentityService/CreateTenantInvitations", many, http.Header{})
		require.NoError(t, err)
		_, err = w.Again(ctx, "MakeMeAnAdmin", many)
		require.Error(t, err)
	})
}

// An app whose calls do not come to its project's own host says by its product whose it is.
func TestEdgeAdmitOfAProduct(t *testing.T) {
	t.Parallel()
	db, host := storetest.New(t)
	acme, closed := storetest.Project(t, db), storetest.Project(t, db)
	id := func(ctx context.Context) string { return identity.ProjectOf(ctx).ID }
	_, err := db.Exec(closed, `UPDATE projects SET status = 'suspended' WHERE id = $1`, id(closed))
	require.NoError(t, err)
	begins := func(product string) proto.Message { return &identitypb.StartProofRequest{Product: product} }

	for name, c := range map[string]struct {
		in   context.Context
		v    middleware.Verified
		call string
		sent proto.Message
		want string // Empty where it is refused.
	}{
		"a claimed one":      {middleware.WithProjectUnnamed(host), middleware.Verified{}, "StartProof", begins("acme-app"), id(acme)},
		"a project's id":     {middleware.WithProjectUnnamed(host), middleware.Verified{}, "StartProof", begins(id(acme)), id(acme)},
		"none":               {middleware.WithProjectUnnamed(host), middleware.Verified{}, "StartProof", begins(""), id(host)},
		"nobody's":           {middleware.WithProjectUnnamed(host), middleware.Verified{}, "StartProof", begins("beta-app"), ""},
		"a suspended one's":  {middleware.WithProjectUnnamed(host), middleware.Verified{}, "StartProof", begins(id(closed)), ""},
		"at another's host":  {host, middleware.Verified{}, "StartProof", begins("acme-app"), ""},
		"at the host of its": {acme, middleware.Verified{}, "StartProof", begins("acme-app"), id(acme)},
		"in the part of a proof that begins it": {
			middleware.WithProjectUnnamed(host),
			middleware.Verified{},
			"FinishProof",
			&identitypb.FinishProofRequest{Start: &identitypb.StartProofRequest{Product: "acme-app"}}, id(acme),
		},
		"beside a session": {
			host, middleware.Verified{Claims: edgeAlice(id(host))}, "StartProof", begins("acme-app"), id(host),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newEdgeWorld(t, db, gate.Host{})
			w.products["acme-app"] = id(acme)
			ctx, err := w.Admit(middleware.WithVerified(c.in, c.v), "/identity.v1.IdentityService/"+c.call, c.sent, http.Header{})
			if c.want == "" {
				answer, _ := edgeAnswer(t, w.Answer(ctx, err))
				assert.Equal(t, connect.CodeInvalidArgument, answer.Code())
				assert.Equal(t, "unknown product", answer.Message(), "nobody learns which of them it is")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, identity.ProjectOf(ctx).ID)
		})
	}
}

// Every request anybody may send without signing in is walked for a field that names the project, so that one added to
// the contract is read by the edge and not passed over.
func TestEveryProductAnybodySendsIsRead(t *testing.T) {
	t.Parallel()
	var sending []string
	for procedure, rule := range identity.Asks {
		if rule.Ask != identity.AskNothing {
			continue
		}
		input := edgeService().Methods().ByName(protoreflect.Name(procedure)).Input()
		kind, err := protoregistry.GlobalTypes.FindMessageByName(input.FullName())
		require.NoError(t, err)
		msg := kind.New()
		for i := range input.Fields().Len() {
			field := input.Fields().Get(i)
			if field.Message() == nil || field.IsList() || field.IsMap() {
				continue
			}
			if inner := field.Message().Fields().ByName("product"); inner != nil {
				msg.Mutable(field).Message().Set(inner, protoreflect.ValueOfString("acme-app"))
				sending = append(sending, procedure+"."+string(field.Name()))
				assert.Equal(t, "acme-app", productIn(msg.Interface()), "%s.%s.product names a project nobody reads", procedure, field.Name())
				msg = kind.New()
			}
		}
		if field := input.Fields().ByName("product"); field != nil {
			msg.Set(field, protoreflect.ValueOfString("acme-app"))
			sending = append(sending, procedure)
			assert.Equal(t, "acme-app", productIn(msg.Interface()), "%s.product names a project nobody reads", procedure)
		}
	}
	assert.ElementsMatch(t, []string{
		"FindWays", "FinishProof.start", "GetLook", "NativeOAuthLogin", "PasswordSignup", "RequestPasswordReset", "StartProof",
	}, sending)
	assert.Empty(t, productIn(&identitypb.GetCurrentUserRequest{}))
}

func TestEdgeAdmitWhenNobodyCanSayWhoCalls(t *testing.T) {
	t.Parallel()
	w := newEdgeWorld(t, nil, gate.Host{})
	in := middleware.WithVerified(t.Context(), middleware.Verified{Err: errors.New("the pool is closed")})
	for call, sent := range map[string]proto.Message{
		"GetCurrentUser": &identitypb.GetCurrentUserRequest{},
		"GetLook":        &identitypb.GetLookRequest{}, // It asks nothing, and is not served either.
	} {
		_, err := w.Admit(in, "/identity.v1.IdentityService/"+call, sent, http.Header{})
		answer, _ := edgeAnswer(t, err)
		assert.Equal(t, connect.CodeUnavailable, answer.Code(), call)
		assert.NotContains(t, answer.Message(), "pool", call)
	}
	assert.Len(t, w.logs.FilterMessage("request_error").All(), 2)
}

func TestEdgeAdmitOfACallNobodyHas(t *testing.T) {
	t.Parallel()
	w := newEdgeWorld(t, nil, gate.Host{})
	_, err := w.Admit(t.Context(), "/identity.v1.IdentityService/MakeMeAnAdmin", &identitypb.GetLookRequest{}, http.Header{})
	var refused *identity.Refusal
	require.Error(t, err)
	assert.NotErrorAs(t, err, &refused, "a call without a row is a fault of this server")
}

func TestCallerFrom(t *testing.T) {
	t.Parallel()
	const network = "203.0.113.7"
	for name, c := range map[string]struct {
		claims *jwt.Claims
		want   identity.Caller
	}{
		"nobody": {want: identity.Caller{Procedure: "GetLook", Network: network}},
		"a person": {
			claims: &jwt.Claims{
				Sub: "alice", SID: "a session", Project: "a project", Tenant: "acme", TenantRole: "admin", TenantDuties: []string{"people"},
				Opens: jwt.OpensTenants, AMR: []string{"pwd"}, AuthTime: 7,
			},
			want: identity.Caller{
				Procedure: "GetLook", Network: network, UserID: "alice", SID: "a session", ProjectID: "a project",
				Claims: identity.Claims{
					Kind: identity.ClaimPerson, Tenant: "acme", TenantRole: "admin", TenantDuties: []string{"people"},
					Opens: identity.OpensTenants, AMR: []string{"pwd"}, AuthTime: 7,
				},
			},
		},
		"a child": {
			claims: &jwt.Claims{Sub: "carol", Child: true},
			want:   identity.Caller{Procedure: "GetLook", Network: network, UserID: "carol", Claims: identity.Claims{Kind: identity.ClaimChild}},
		},
		"an anonymous visitor": {
			claims: &jwt.Claims{Sub: "someone", Anonymous: true},
			want:   identity.Caller{Procedure: "GetLook", Network: network, UserID: "someone", Claims: identity.Claims{Kind: identity.ClaimAnonymous}},
		},
		"a non-human identity": {
			claims: &jwt.Claims{Sub: "robot", Kind: "non_human"},
			want:   identity.Caller{Procedure: "GetLook", Network: network, UserID: "robot", Claims: identity.Claims{Kind: identity.ClaimNonHuman}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := callerFrom("GetLook", network, middleware.Verified{Claims: c.claims}, http.Header{})
			assert.Equal(t, c.want, got)

			claimed := http.Header{}
			for _, header := range []string{
				middleware.AuthenticatedUserIDHeader, middleware.AuthenticatedTenantHeader, middleware.AuthenticatedProjectHeader,
				middleware.AuthenticatedAuthTimeHeader, middleware.AuthenticatedSessionIDHeader, middleware.AuthenticatedAMRHeader,
				middleware.AuthenticatedRecoveryEmailIDHeader, middleware.ClientIPHeader, "X-Forwarded-For",
			} {
				claimed.Set(header, "bob")
			}
			assert.Equal(t, c.want, callerFrom("GetLook", network, middleware.Verified{Claims: c.claims}, claimed), "a header says nothing of who calls")
		})
	}
}

func TestUserAgentIn(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ sent, want string }{
		"none":                    {"", ""},
		"an app":                  {"An app/1.0 (Phone; 17)", "An app/1.0 (Phone; 17)"},
		"one without end":         {strings.Repeat("a", 2000), strings.Repeat("a", 512)},
		"one without end, in ü":   {strings.Repeat("ü", 2000), strings.Repeat("ü", 512)},
		"one with a line's end":   {"An app\r\nrefused\x00\x1b[2J", "An apprefused[2J"},
		"one that is no text":     {"An app\xff\xfe/1", "An app/1"},
		"one that turns the text": {"An app\u202e0.1", "An app0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, userAgentIn(http.Header{"User-Agent": {c.sent}}))
		})
	}
}

func TestLanguageIn(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sent []string
		want string
	}{
		"none":                         {nil, ""},
		"one":                          {[]string{"de"}, "de"},
		"the one wanted most":          {[]string{"hi;q=0.5,fr-CA;q=0.9,en;q=0.1"}, "fr-CA"},
		"the first of two alike":       {[]string{"en-GB,de"}, "en-GB"},
		"over two lines":               {[]string{"de;q=0.2", "pt-BR"}, "pt-BR"},
		"with a script":                {[]string{"zh-Hant-TW"}, "zh-Hant-TW"},
		"no more than those three":     {[]string{"de-DE-u-co-phonebk"}, "de-DE"},
		"any":                          {[]string{"*"}, ""},
		"one that is not wanted":       {[]string{"fr;q=0,en"}, "en"},
		"any comes first":              {[]string{"*,es;q=0.5"}, "es"},
		"not a list of languages":      {[]string{"de;q=many"}, ""},
		"a line's end is no language":  {[]string{"de\r\nX: y"}, ""},
		"a language that is not there": {[]string{"nonsense"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, languageIn(http.Header{"Accept-Language": c.sent}))
		})
	}
}

func edgeBasic(credentials string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
}

func TestPresentedIn(t *testing.T) {
	t.Parallel()
	keys := func(of ...string) map[string]string {
		all := map[string]string{}
		for pair := range slices.Chunk(of, 2) {
			all[pair[0]] = pair[1]
		}
		return all
	}
	for name, c := range map[string]struct {
		sent http.Header
		want gate.Presented
	}{
		"none":                          {nil, gate.Presented{Keys: keys()}},
		"the server's secret":           {http.Header{middleware.AdminAPISecretHeader: {"s"}}, gate.Presented{AdminSecret: "s", Keys: keys()}},
		"a reader of the directory":     {http.Header{DirectoryKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("directory_reader", "a.b")}},
		"the product's staff":           {http.Header{middleware.TenantOperatorKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("tenant_operator", "a.b")}},
		"a classifier of accounts":      {http.Header{AccountClassifierKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("account_classifier", "a.b")}},
		"a reader of children":          {http.Header{ManagedChildKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("managed_child_reader", "a.b")}},
		"a carrier of mail":             {http.Header{DeliveryReporterKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("delivery_reporter", "a.b")}},
		"a host of mailboxes":           {http.Header{MailHostKeyHeader: {"a.b"}}, gate.Presented{Keys: keys("mail_host", "a.b")}},
		"two of two kinds":              {http.Header{DirectoryKeyHeader: {"a.b"}, ManagedChildKeyHeader: {"c.d"}}, gate.Presented{Keys: keys("directory_reader", "a.b", "managed_child_reader", "c.d")}},
		"two of one kind are none":      {http.Header{DirectoryKeyHeader: {"a.b", "c.d"}}, gate.Presented{Keys: keys()}},
		"two secrets are none":          {http.Header{middleware.AdminAPISecretHeader: {"s", "t"}}, gate.Presented{Keys: keys()}},
		"an app":                        {http.Header{"Authorization": {edgeBasic("app:secret")}}, gate.Presented{Keys: keys(), ClientID: "app", ClientSecret: "secret"}},
		"an app with a colon in its id": {http.Header{"Authorization": {edgeBasic("app%3A1:se%2Fc:ret")}}, gate.Presented{Keys: keys(), ClientID: "app:1", ClientSecret: "se/c:ret"}},
		"an app that cannot be read":    {http.Header{"Authorization": {edgeBasic("app%3:secret")}}, gate.Presented{Keys: keys()}},
		"an app sent twice":             {http.Header{"Authorization": {edgeBasic("app:secret"), edgeBasic("app:secret")}}, gate.Presented{Keys: keys()}},
		"a bearer token":                {http.Header{"Authorization": {"Bearer a.b.c"}}, gate.Presented{Keys: keys()}},
		"the project by its key":        {http.Header{middleware.ProjectKeyHeader: {"pk_1"}}, gate.Presented{Keys: keys(), ProjectKey: true}},
		"the project by two keys":       {http.Header{middleware.ProjectKeyHeader: {"pk_1", "pk_2"}}, gate.Presented{Keys: keys(), ProjectKey: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sent := http.Header{}
			for header, values := range c.sent {
				for _, value := range values {
					sent.Add(header, value)
				}
			}
			assert.Equal(t, c.want, presentedIn(sent))
		})
	}
}

// Every kind of machine credential that a row takes can be sent.
func TestEveryCredentialHasItsHeader(t *testing.T) {
	t.Parallel()
	ofClients := []string{"app_client", "resource_server"} // They come as a client's own id and secret.
	sent := slices.Collect(maps.Values(keyHeaders))
	for call, rule := range identity.Asks {
		if rule.Credential != "" && !slices.Contains(ofClients, rule.Credential) {
			assert.Contains(t, sent, rule.Credential, call)
		}
	}
}

func TestWhyNobody(t *testing.T) {
	t.Parallel()
	nobody := identity.Refuse(connect.CodeUnauthenticated, refusal.MissingBearer, "this call takes a token")
	other := identity.Refuse(connect.CodePermissionDenied, refusal.CallerOtherTenant, "this token is for another tenant")
	fault := errors.New("the pool is closed")
	renew := func(reason refusal.Reason) error {
		return identity.Refuse(connect.CodeUnauthenticated, reason, "Invalid or expired access token")
	}
	for name, c := range map[string]struct {
		err     error
		refused refusal.Reason
		want    error
	}{
		"no token":                           {nobody, "", nobody},
		"one that ran out":                   {nobody, refusal.TokenExpired, renew(refusal.TokenExpired)},
		"one that is none":                   {nobody, refusal.TokenInvalid, renew(refusal.TokenInvalid)},
		"one for another service":            {nobody, refusal.TokenAudience, renew(refusal.TokenAudience)},
		"one for another purpose":            {nobody, refusal.TokenPurpose, renew(refusal.TokenPurpose)},
		"one of a session that ended":        {nobody, refusal.SessionRevoked, renew(refusal.SessionRevoked)},
		"one for a tenant nobody may be in":  {nobody, refusal.TokenTenantRejected, renew(refusal.TokenTenantRejected)},
		"one inside another error":           {fmt.Errorf("asking: %w", nobody), refusal.TokenExpired, renew(refusal.TokenExpired)},
		"a refusal about something else":     {other, refusal.TokenExpired, other},
		"a fault says nothing about a token": {fault, refusal.TokenExpired, fault},
		"one of another project": {nobody, refusal.TokenProjectMismatch, identity.Refuse(connect.CodePermissionDenied,
			refusal.TokenProjectMismatch, "access token was issued for a different project")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, whyNobody(c.err, middleware.Verified{Refused: c.refused}))
		})
	}
}
