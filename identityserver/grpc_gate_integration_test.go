package identityserver_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

const (
	edgeShop = "shop"
	// edgeOK is the code of a call that was answered.
	edgeOK = connect.Code(0)
)

// edgeLine is one line of the audit list, without its time and the name each library gives itself.
type edgeLine struct {
	ID           string `db:"id"`
	TenantID     string `db:"tenant_id"`
	EventType    string `db:"event_type"`
	Actor        string `db:"actor"`
	ActorAddress string `db:"actor_address"`
	Target       string `db:"target"`
	IPAddress    string `db:"ip_address"`
	Success      bool   `db:"success"`
	Reason       string `db:"reason"`
}

// edgeAnswer is what came of one call: what its caller got, and what was written down.
type edgeAnswer struct {
	Code    connect.Code
	Message string
	Details []string
	Lines   []edgeLine
}

// edgeNo is a refusal that a call is known to meet at the gate. A zero one says nothing of the call.
type edgeNo struct {
	code   connect.Code
	reason refusal.Reason
}

// edgeWay sends one call one way.
type edgeWay func(ctx context.Context, headers map[string]string) edgeAnswer

// edgeSend makes the two ways of one call out of the servers' clients.
type edgeSend func(identityv1connect.IdentityServiceClient, identitypb.IdentityServiceClient) (overHTTP, native edgeWay)

// edgeBoth is a call with its request, for either way.
func edgeBoth[Req, Res any](in *Req,
	overHTTP func(identityv1connect.IdentityServiceClient, context.Context, *connect.Request[Req]) (*connect.Response[Res], error),
	native func(identitypb.IdentityServiceClient, context.Context, *Req, ...grpc.CallOption) (*Res, error),
) edgeSend {
	return func(web identityv1connect.IdentityServiceClient, rpc identitypb.IdentityServiceClient) (edgeWay, edgeWay) {
		return func(ctx context.Context, headers map[string]string) edgeAnswer {
				req := connect.NewRequest(in)
				for name, value := range headers {
					req.Header().Set(name, value)
				}
				_, err := overHTTP(web, ctx, req)
				return edgeOverHTTP(err)
			}, func(ctx context.Context, headers map[string]string) edgeAnswer {
				_, err := native(rpc, metadata.NewOutgoingContext(ctx, metadata.New(headers)), in)
				return edgeNative(err)
			}
	}
}

func edgeOverHTTP(err error) edgeAnswer {
	if err == nil {
		return edgeAnswer{}
	}
	answer := edgeAnswer{Code: connect.CodeOf(err), Message: err.Error()}
	var refused *connect.Error
	if errors.As(err, &refused) {
		answer.Message = refused.Message()
		for _, detail := range refused.Details() {
			answer.Details = append(answer.Details, detail.Type()+" "+hex.EncodeToString(detail.Bytes()))
		}
	}
	return answer
}

func edgeNative(err error) edgeAnswer {
	said := status.Convert(err)
	answer := edgeAnswer{Code: connect.Code(said.Code()), Message: said.Message()}
	for _, detail := range said.Proto().GetDetails() {
		answer.Details = append(answer.Details, string(detail.MessageName())+" "+hex.EncodeToString(detail.GetValue()))
	}
	return answer
}

// edgeServers is one server on one database, with both ways in.
type edgeServers struct {
	db     *store.DB
	signer *jwttest.Signer
	web    identityv1connect.IdentityServiceClient
	rpc    identitypb.IdentityServiceClient
	seen   map[string]bool
}

func newEdgeServers(t *testing.T) *edgeServers {
	t.Helper()
	dsn := storetest.DSN(t)
	s := &edgeServers{signer: jwttest.NewSigner(t, "both-ways"), seen: map[string]bool{}}
	srv := newTestServerWith(t, func(c *config.Config) {
		c.PostgresDSN = dsn
		c.DefaultProjectID, c.StaffProjectID = edgeShop, "staff"
		c.ProjectSecretsKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		c.RevocationMode = config.RevocationModeSession
	}, func(o *identityserver.Options) {
		o.Signer = s.signer
	})
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(web.Close)
	s.web = identityv1connect.NewIdentityServiceClient(web.Client(), web.URL)
	s.rpc = serveGRPC(t, srv)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	s.db = store.New(pool)
	return s
}

// inShop is a context for the project everything of these tests is in.
func (s *edgeServers) inShop(ctx context.Context) context.Context {
	return identity.WithProject(ctx, identity.Project{ID: edgeShop})
}

// fill adds Alice, whose robot has a name of its own, and Olive, who owns Acme. Their sessions began two hours ago, so
// nothing they proved is recent. Of Alice's two, one ended.
func (s *edgeServers) fill(t *testing.T) (operatorKey string) {
	t.Helper()
	const secret = "the-secret-of-a-credential"
	digest := sha256.Sum256([]byte(secret))
	then := time.Now().Add(-2 * time.Hour).UnixMilli()
	for _, row := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, project_id, name, role, status, created_at_ms, updated_at_ms) VALUES
			('alice', $1, 'Alice', 'member', 'active', $2, $2), ('olive', $1, 'Olive', 'admin', 'active', $2, $2)`, []any{edgeShop, then}},
		{`INSERT INTO users (id, project_id, name, role, identity_kind, owner_user_id, created_at_ms, updated_at_ms) VALUES
			('robot', $1, 'Robot', 'member', 'non_human', 'alice', $2, $2)`, []any{edgeShop, then}},
		{`INSERT INTO non_human_identity_states (project_id, identity_id, owner_tenant_id, suspended_authority) VALUES
			($1, 'robot', '', 0)`, []any{edgeShop}},
		{`INSERT INTO identifiers (id, project_id, user_id, kind, value, address, domain, use, state, added_at_ms, value_key_version) VALUES
			('alice-address', $1, 'alice', 'email', 'alice@acme.example', 'alice@acme.example', 'acme.example', 'sign_in', 'active', $2, 0),
			('olive-address', $1, 'olive', 'email', 'olive@acme.example', 'olive@acme.example', 'acme.example', 'sign_in', 'active', $2, 0)`, []any{edgeShop, then}},
		{`INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES
			('acme', $1, 'Acme', 'claimed', $2, $2)`, []any{edgeShop, then}},
		{`INSERT INTO tenant_memberships (id, project_id, tenant_id, user_id, identifier_id, source, role, duties, status, created_at_ms, updated_at_ms) VALUES
			('olive-at-acme', $1, 'acme', 'olive', 'olive-address', 'added', 'owner', '{}', 'active', $2, $2)`, []any{edgeShop, then}},
		{`INSERT INTO sessions (id, project_id, sid, user_id, created_at_ms, revoked_at_ms, ended_why) VALUES
			('alice-open', $1, 'alice-open', 'alice', $2, 0, ''), ('alice-ended', $1, 'alice-ended', 'alice', $2, $2, 'signed_out'),
			('olive-open', $1, 'olive-open', 'olive', $2, 0, ''), ('robot-open', $1, 'robot-open', 'robot', $2, 0, '')`, []any{edgeShop, then}},
		// The server ends a session that nothing can renew any more, a minute after it started at the latest.
		{`INSERT INTO refresh_tokens (id, project_id, token_hash, user_id, sid, expires_at_ms, created_at_ms) VALUES
			('alice-renews', $1, 'alice-renews', 'alice', 'alice-open', $3, $2), ('olive-renews', $1, 'olive-renews', 'olive', 'olive-open', $3, $2),
			('robot-renews', $1, 'robot-renews', 'robot', 'robot-open', $3, $2)`, []any{edgeShop, then, time.Now().Add(time.Hour).UnixMilli()}},
		{`INSERT INTO session_proofs (project_id, sid, attempt_id, identifier_id, way, proved_at_ms) VALUES
			($1, 'alice-open', 'one', 'alice-address', 'email_code', $2), ($1, 'olive-open', 'two', 'olive-address', 'email_code', $2)`, []any{edgeShop, then}},
		{`INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms) VALUES
			('operator-key', $1, 'tenant_operator', 'operator-key', $3, 'active', $2)`, []any{edgeShop, then, hex.EncodeToString(digest[:])}},
	} {
		_, err := s.db.Exec(s.inShop(t.Context()), row.sql, row.args...)
		require.NoError(t, err)
	}
	return "operator-key." + secret
}

// token is a bearer header of one of the shop's accounts, as change leaves it.
func (s *edgeServers) token(t *testing.T, sub, sid string, lifetime time.Duration, change func(*jwt.Claims)) map[string]string {
	t.Helper()
	claims := jwt.Claims{Sub: sub, SID: sid, Project: edgeShop, Tenant: "tenant", Role: identity.RoleMember, Opens: jwt.OpensAccount}
	if change != nil {
		change(&claims)
	}
	token, err := s.signer.SignAccessToken(t.Context(), claims, lifetime)
	require.NoError(t, err)
	return map[string]string{"Authorization": "Bearer " + token}
}

// written returns the lines of the shop's audit list that it did not return before.
func (s *edgeServers) written(t *testing.T) (lines []edgeLine) {
	t.Helper()
	rows, err := s.db.Query(s.inShop(t.Context()), `
		SELECT id, tenant_id, event_type, actor, actor_address, target, ip_address, success, COALESCE(details->>'reason', '') AS reason
		FROM audit_events WHERE project_id = $1 ORDER BY occurred_at_ms, id`, edgeShop)
	require.NoError(t, err)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[edgeLine])
	require.NoError(t, err)
	for _, line := range all {
		if s.seen[line.ID] {
			continue
		}
		s.seen[line.ID] = true
		line.ID = ""
		lines = append(lines, line)
	}
	return lines
}

func TestBothWaysInMeetOneGate(t *testing.T) {
	t.Parallel()
	s := newEdgeServers(t)
	operatorKey := s.fill(t)
	s.written(t) // What the start of the server wrote is of no call.

	// Olive may do more than anybody here, and has a session that is live.
	claimed := map[string]string{
		"X-Authenticated-User-Id": "olive", "X-Authenticated-Session-Id": "olive-open", "X-Authenticated-Amr": "webauthn",
		"X-Authenticated-Auth-Time": "4102444800", "X-Authenticated-Project": edgeShop, "X-Authenticated-Tenant": "acme",
	}
	nobody, foreign := connect.CodeUnauthenticated, connect.CodePermissionDenied
	callers := []struct {
		name    string
		headers map[string]string
		// unknown is what every call that asks for somebody answers this caller, where the server knows nobody by it.
		unknown connect.Code
	}{
		{"nobody", nil, nobody},
		{"a token that ran out", s.token(t, "alice", "alice-open", -time.Minute, nil), nobody},
		{"a token of another project", s.token(t, "alice", "alice-open", time.Hour, func(c *jwt.Claims) { c.Project = "beta" }), foreign},
		{"a session that ended", s.token(t, "alice", "alice-ended", time.Hour, nil), nobody},
		{"alice", s.token(t, "alice", "alice-open", time.Hour, nil), edgeOK},
		{"robot", s.token(t, "robot", "robot-open", time.Hour, func(c *jwt.Claims) { c.Kind = "non_human" }), edgeOK},
		{"operator-key", map[string]string{"X-Tenant-Operator-Key": operatorKey}, nobody},
	}
	denied := func(reason refusal.Reason) edgeNo { return edgeNo{connect.CodePermissionDenied, reason} }
	calls := []struct {
		name string
		send edgeSend
		// open says that the call asks nothing of its caller, and byKey that the operator's key serves it.
		open, byKey  bool
		alice, robot edgeNo
	}{
		{name: "GetLook", open: true, send: edgeBoth(&identitypb.GetLookRequest{},
			identityv1connect.IdentityServiceClient.GetLook, identitypb.IdentityServiceClient.GetLook)},
		{name: "GetCurrentUser", send: edgeBoth(&identitypb.GetCurrentUserRequest{},
			identityv1connect.IdentityServiceClient.GetCurrentUser, identitypb.IdentityServiceClient.GetCurrentUser)},
		{name: "ListMySessions", send: edgeBoth(&identitypb.ListMySessionsRequest{},
			identityv1connect.IdentityServiceClient.ListMySessions, identitypb.IdentityServiceClient.ListMySessions)},
		{
			name: "ChangePassword", send: edgeBoth(&identitypb.ChangePasswordRequest{CurrentPassword: "one", NewPassword: "two"},
				identityv1connect.IdentityServiceClient.ChangePassword, identitypb.IdentityServiceClient.ChangePassword),
			alice: edgeNo{connect.CodeFailedPrecondition, refusal.MoreProofNeeded}, robot: denied(refusal.CallerIsNonHuman),
		},
		{
			name: "ListTenantMembers", send: edgeBoth(&identitypb.ListTenantMembersRequest{TenantId: "acme"},
				identityv1connect.IdentityServiceClient.ListTenantMembers, identitypb.IdentityServiceClient.ListTenantMembers),
			alice: denied(refusal.CallerOtherTenant), robot: denied(refusal.CallerOtherTenant),
		},
		{
			name: "ListNonHumanIdentityKeys", send: edgeBoth(&identitypb.ListNonHumanIdentityKeysRequest{NonHumanIdentityId: "made-up"},
				identityv1connect.IdentityServiceClient.ListNonHumanIdentityKeys, identitypb.IdentityServiceClient.ListNonHumanIdentityKeys),
			alice: denied(refusal.NamedIdentityUnknown), robot: denied(refusal.CallerIsNonHuman),
		},
		{
			name: "CreateGroup", send: edgeBoth(&identitypb.CreateGroupRequest{Name: "Night shift"},
				identityv1connect.IdentityServiceClient.CreateGroup, identitypb.IdentityServiceClient.CreateGroup),
			alice: denied(refusal.CallerProjectRole), robot: denied(refusal.CallerProjectRole),
		},
		{
			name: "AdminListTenants", byKey: true, send: edgeBoth(&identitypb.AdminListTenantsRequest{ProjectId: edgeShop},
				identityv1connect.IdentityServiceClient.AdminListTenants, identitypb.IdentityServiceClient.AdminListTenants),
			alice: denied(refusal.CallerProjectRole), robot: denied(refusal.CallerProjectRole),
		},
		{
			name: "ClassifyAccounts", send: edgeBoth(&identitypb.ClassifyAccountsRequest{UserIds: []string{"alice"}},
				identityv1connect.IdentityServiceClient.ClassifyAccounts, identitypb.IdentityServiceClient.ClassifyAccounts),
			alice: edgeNo{connect.CodeUnauthenticated, refusal.CredentialNeeded}, robot: edgeNo{connect.CodeUnauthenticated, refusal.CredentialNeeded},
		},
		{
			name: "AdminListProjects", send: edgeBoth(&identitypb.AdminListProjectsRequest{},
				identityv1connect.IdentityServiceClient.AdminListProjects, identitypb.IdentityServiceClient.AdminListProjects),
			alice: denied(refusal.CallerNotOperator), robot: denied(refusal.CallerNotOperator),
		},
	}

	// The cases share the audit list, so they run one after another.
	for _, call := range calls {
		overHTTP, native := call.send(s.web, s.rpc)
		for _, caller := range callers {
			t.Run(call.name+", "+caller.name, func(t *testing.T) {
				answer := func(way edgeWay, more map[string]string) edgeAnswer {
					headers := maps.Clone(more)
					if headers == nil {
						headers = map[string]string{}
					}
					maps.Copy(headers, caller.headers)
					got := way(t.Context(), headers)
					got.Lines = s.written(t)
					return got
				}
				first := answer(overHTTP, nil)
				assert.Equal(t, first, answer(native, nil), "over native gRPC")
				assert.Equal(t, first, answer(overHTTP, claimed), "over HTTP, claiming to be Olive")
				assert.Equal(t, first, answer(native, claimed), "over native gRPC, claiming to be Olive")

				no := edgeNo{code: caller.unknown}
				switch {
				case call.open, call.byKey && caller.name == "operator-key":
					no = edgeNo{}
					assert.Empty(t, first.Lines, "nothing was refused")
				case caller.name == "alice":
					no = call.alice
				case caller.name == "robot":
					no = call.robot
				default:
					assert.Empty(t, first.Lines, "whoever nobody knows fills no list")
				}
				if no.code == edgeOK {
					assert.NotContains(t, []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, first.Code)
					return
				}
				assert.Equal(t, no.code, first.Code, first.Message)
				switch no.reason {
				case "":
				case refusal.MoreProofNeeded:
					assert.Len(t, first.Details, 1, "the steps that are missing")
					assert.Empty(t, first.Lines, "whoever is asked for more was not refused")
				default:
					require.Len(t, first.Lines, 1)
					line := first.Lines[0]
					assert.Equal(t, edgeLine{
						EventType: "call_refused", Actor: caller.name, Target: call.name, IPAddress: "127.0.0.1",
						Reason: string(no.reason), TenantID: line.TenantID, ActorAddress: line.ActorAddress,
					}, line)
				}
			})
		}
	}
}
