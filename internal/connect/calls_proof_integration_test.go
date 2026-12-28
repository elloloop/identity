package connect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
)

// proofCallsClient serves the calls behind the edge as a server does, and returns a client of an app of the project.
func proofCallsClient(ctx context.Context, t *testing.T, calls proofCalls, w *proofCallsWorld) identityv1connect.IdentityServiceClient {
	t.Helper()
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{
		Gate: gate.New(gate.Deps{Asks: identity.Asks, Log: w.log}), Names: names, Offers: proofCallsOffers{}, Log: w.log,
	})
	mux := http.NewServeMux()
	mux.Handle(identityv1connect.NewIdentityServiceHandler(areaCalls{proofCalls: calls}, connect.WithInterceptors(edge)))
	project := identity.ProjectOf(ctx)
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(rw, r.WithContext(identity.WithProject(r.Context(), project)))
	}))
	t.Cleanup(server.Close)
	return identityv1connect.NewIdentityServiceClient(server.Client(), server.URL)
}

// proofCallsTold checks what an app is told of a refusal, and returns its details as the app reads them.
func proofCallsTold(t *testing.T, err error, code connect.Code) []proto.Message {
	t.Helper()
	var answer *connect.Error
	require.ErrorAs(t, err, &answer)
	assert.Equal(t, code, answer.Code())
	assert.NotEmpty(t, answer.Message())
	assert.NotContains(t, answer.Message(), "@")
	details := make([]proto.Message, len(answer.Details()))
	for i, detail := range answer.Details() {
		value, err := detail.Value()
		require.NoError(t, err)
		details[i] = value
	}
	return details
}

// TestAProofThroughTheCalls is what an app sees that knows no more than the contract. newProofCalls checks at the end
// that the log has no code, password or address of it.
func TestAProofThroughTheCalls(t *testing.T) {
	t.Parallel()
	calls, w, ctx := newProofCalls(t)
	app := proofCallsClient(ctx, t, calls, w)
	const signIn = identitypb.ProofUse_PROOF_USE_SIGN_IN
	begin := func(t *testing.T, m *identitypb.StartProofRequest) *identitypb.StartProofResponse {
		t.Helper()
		res, err := app.StartProof(ctx, proofCallsAssured(m))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		require.NotEmpty(t, res.Msg.GetProofId())
		return res.Msg
	}
	finish := func(t *testing.T, m *identitypb.FinishProofRequest) *identitypb.FinishProofResponse {
		t.Helper()
		res, err := app.FinishProof(ctx, proofCallsAssured(m))
		require.NoError(t, err)
		proofCallsUnstored(t, res)
		return res.Msg
	}
	byPassword := func(address string) *identitypb.FinishProofRequest {
		return &identitypb.FinishProofRequest{
			Start:  &identitypb.StartProofRequest{Use: signIn, Way: identitypb.Way_WAY_PASSWORD, Address: address},
			Answer: &identitypb.FinishProofRequest_Password{Password: proofCallsPassword},
		}
	}

	t.Run("a code", func(t *testing.T) {
		alice := w.person("alice@beta.example")
		asked := begin(t, proofCallsMail(signIn, "alice@beta.example"))
		assert.Equal(t, "alice@beta.example", asked.GetCodeSent().GetShown())
		answer := finish(t, proofCallsAnswer(asked.GetProofId(), proofCallsCode))
		proofCallsOpened(t, w, alice, answer)
		assert.False(t, answer.GetSignedIn().GetNewAccount())
	})

	t.Run("a password in one call", func(t *testing.T) {
		bob := w.person("bob@beta.example")
		w.passwords[bob] = proofCallsPassword
		proofCallsOpened(t, w, bob, finish(t, byPassword("bob@beta.example")))
	})

	t.Run("a second step that names the first", func(t *testing.T) {
		carol := w.person("carol@beta.example")
		w.passwords[carol] = proofCallsPassword
		w.answers[carol] = []string{identity.WayAuthenticator}
		first := finish(t, byPassword("carol@beta.example"))
		require.Len(t, first.GetNext().GetAnyOf(), 1, "%v", first)
		assert.Equal(t, identitypb.Way_WAY_AUTHENTICATOR, first.GetNext().GetAnyOf()[0].GetWay())
		second := begin(t, &identitypb.StartProofRequest{
			Use: signIn, Way: identitypb.Way_WAY_AUTHENTICATOR, AfterProofId: first.GetProofId(),
		})
		proofCallsOpened(t, w, carol, finish(t, proofCallsAnswer(second.GetProofId(), proofCallsCode)))
	})

	t.Run("a wrong code, and a second one too soon", func(t *testing.T) {
		asked := begin(t, proofCallsMail(signIn, "dan@beta.example"))
		_, err := app.FinishProof(ctx, proofCallsAssured(proofCallsAnswer(asked.GetProofId(), "000000")))
		assert.Empty(t, proofCallsTold(t, err, connect.CodeUnauthenticated))

		_, err = app.StartProof(ctx, proofCallsAssured(proofCallsMail(signIn, "dan@beta.example")))
		details := proofCallsTold(t, err, connect.CodeResourceExhausted)
		require.Len(t, details, 1)
		retry, ok := details[0].(*errdetails.RetryInfo)
		require.True(t, ok, "%T", details[0])
		assert.Positive(t, retry.GetRetryDelay().AsDuration())
		assert.LessOrEqual(t, retry.GetRetryDelay().AsDuration(), time.Minute)
	})

	t.Run("an address that nothing reaches", func(t *testing.T) {
		untilMs := time.Now().Add(time.Hour).UnixMilli()
		w.bounced["erin@beta.example"] = untilMs
		_, err := app.StartProof(ctx, proofCallsAssured(proofCallsMail(signIn, "erin@beta.example")))
		details := proofCallsTold(t, err, connect.CodeFailedPrecondition)
		require.Len(t, details, 1)
		callsSame(t, &identitypb.AddressUnreachableDetails{TryAgainAt: msToTimestamp(untilMs)}, details[0])
	})

	t.Run("an address that a company opens with its own sign-in", func(t *testing.T) {
		w.controller = &identity.Controller{
			TenantID: "tenant-acme", DomainID: "domain", Domain: "acme.example", VerifiedAtMs: 1,
			Rule: identity.TenantRule{TenantID: "tenant-acme", AddressWays: []string{identity.WayCompany}},
		}
		w.connections = []identity.SignInConnection{{ID: "connection", TenantID: "tenant-acme", State: "on"}}
		_, err := app.StartProof(ctx, proofCallsAssured(proofCallsMail(signIn, "alice@acme.example")))
		details := proofCallsTold(t, err, connect.CodeFailedPrecondition)
		require.Len(t, details, 1)
		callsSame(t, &identitypb.MoreProofNeededDetails{Steps: []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{{
			Way: identitypb.Way_WAY_COMPANY, ConnectionId: "connection", Name: "with company",
		}}}}}, details[0])
	})

	t.Run("an account for an address that somebody holds", func(t *testing.T) {
		w.person("frank@beta.example")
		begun, err := app.BeginPasskeySignup(ctx, proofCallsAssured(&identitypb.BeginPasskeySignupRequest{Email: "frank@beta.example"}))
		require.NoError(t, err)
		_, err = app.CompletePasskeySignup(ctx, connect.NewRequest(&identitypb.CompletePasskeySignupRequest{
			ChallengeId: begun.Msg.GetChallengeId(), CredentialJson: proofCallsCredential, Email: "frank@beta.example",
			OtpCode: proofCallsCode,
		}))
		details := proofCallsTold(t, err, connect.CodeAlreadyExists)
		require.Len(t, details, 1)
		callsSame(t, &identitypb.IdentifierHeldDetails{ProofId: begun.Msg.GetChallengeId()}, details[0])
	})
}
