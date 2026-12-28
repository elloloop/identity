package connect

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

// identifierCallsWorld is a server that answers the calls about what signs in to an account, behind its edge, and a
// client of it. Its calls are made one after another.
type identifierCallsWorld struct {
	*identifierCalls
	// ctx is of the project everybody here is in, and project is what the server knows of it.
	ctx     context.Context
	project identity.Project
	client  identityconnect.IdentityServiceClient
	tokens  map[string]jwt.Claims
	// signIn gives somebody a token.
	signIn func(token, userID string)
	// reason is why the last call was refused, or empty.
	reason string
}

// identifierCallsServed answers the calls about accounts, and no other.
type identifierCallsServed struct {
	unbuilt
	accountCalls
}

func newIdentifierCallsWorld(t *testing.T) *identifierCallsWorld {
	t.Helper()
	db, _ := storetest.New(t)
	base := newGateCallsWorld(t, db)
	project := identifierCallsProject(base.product)
	w := &identifierCallsWorld{
		identifierCalls: identifierCallsOn(db), ctx: identity.WithProject(base.product, project), project: project,
		tokens: base.tokens,
		signIn: func(token, userID string) { base.signIn(base.product, t, token, userID, identity.RoleMember) },
	}
	log := zap.NewNop()
	meters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: db, Reads: store.NewGateReads(db), PlatformAdmins: store.NewPlatformAdmins(db), Sessions: gateCallsSessions{},
		Passwords: gateCallsPasswords{db}, Accounts: gateCallsAccounts{db: db}, Projects: gateCallsProjects{},
		Events: base.events, Asks: identity.Asks, Host: base.host, Meters: meters, Log: log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: gateCallsProjects{}, Offers: gateCallsOffers{}, Log: log})
	_, handler := identityconnect.NewIdentityServiceHandler(
		identifierCallsServed{accountCalls: w.accountCalls}, connect.WithInterceptors(edge))
	server := httptest.NewServer(w.verified(handler))
	t.Cleanup(server.Close)
	w.client = identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	return w
}

// verified stands where a server looks at the token of a request and reads its project, and where it writes down how
// the request ended.
func (w *identifierCallsWorld) verified(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, known := w.tokens[token]
		if !known {
			http.Error(rw, "nobody has this token", http.StatusInternalServerError)
			return
		}
		outcome := &observability.RequestOutcome{}
		ctx := identity.WithProject(observability.WithRequestOutcome(r.Context(), outcome), w.project)
		ctx = middleware.WithVerified(ctx, middleware.Verified{Claims: &claims})
		next.ServeHTTP(rw, r.WithContext(ctx))
		w.reason = outcome.Snapshot().RefusalCode
	})
}

// adds sends a proof of the caller's that they hold these names.
func (w *identifierCallsWorld) adds(t *testing.T, userID string, names ...identity.Identifier) error {
	t.Helper()
	return w.addsBy(t, userID, w.proofs.made(userID, names...))
}

func (w *identifierCallsWorld) addsBy(t *testing.T, userID, proofID string) error {
	t.Helper()
	w.signIn(userID, userID)
	_, err := gateCallsSend(t, w.client.AddIdentifier, userID, &identitypb.AddIdentifierRequest{ProofId: proofID})
	return err
}

func (w *identifierCallsWorld) updates(t *testing.T, userID string, ask *identitypb.UpdateIdentifierRequest) error {
	t.Helper()
	w.signIn(userID, userID)
	_, err := gateCallsSend(t, w.client.UpdateIdentifier, userID, ask)
	return err
}

func (w *identifierCallsWorld) removes(t *testing.T, userID, identifierID string) error {
	t.Helper()
	w.signIn(userID, userID)
	_, err := gateCallsSend(t, w.client.RemoveIdentifier, userID, &identitypb.RemoveIdentifierRequest{IdentifierId: identifierID})
	return err
}

// Every reason of refusal/account.go that the four calls give is made to happen through the handler, and is read as a
// client reads it.
func TestIdentifierErrorsReachTheClient(t *testing.T) {
	t.Parallel()
	w := newIdentifierCallsWorld(t)
	acme := w.acme(w.ctx, t)
	last := 0
	// Each case has people of its own.
	fresh := func() (own, work, number identity.Identifier) {
		last++
		return profileCallsEmail(fmt.Sprintf("alice%02d@example.com", last)),
			profileCallsEmail(fmt.Sprintf("alice%02d@acme.example", last)),
			profileCallsName(identity.KindPhone, fmt.Sprintf("+155501%02d", last))
	}
	person := func(u identity.User, names ...identity.Identifier) string {
		return w.rows.person(w.ctx, t, u, names...)
	}
	// mainOf makes the one address of an account in some state its main one, which it is already.
	mainOf := func(u identity.User) error {
		own, _, _ := fresh()
		return w.updates(t, person(u, own), &identitypb.UpdateIdentifierRequest{IdentifierId: own.ID, Main: new(true)})
	}
	// The detail a case expects, where its refusal has one.
	var detail proto.Message

	reached := map[refusal.Reason]bool{}
	for _, tt := range []struct {
		name   string
		code   connect.Code
		reason refusal.Reason
		ways   func(*identity.ProjectWays)
		ask    func() error
	}{
		{
			name: "somebody else's", code: connect.CodeNotFound, reason: refusal.IdentifierUnknown,
			ask: func() error {
				own, _, number := fresh()
				theirs, _, _ := fresh()
				person(identity.User{}, theirs)
				return w.removes(t, person(identity.User{}, own, number), theirs.ID)
			},
		},
		{
			name: "held by another account, which its company alone does not open", code: connect.CodeAlreadyExists,
			reason: refusal.IdentifierHeld,
			ask: func() error {
				own, work, _ := fresh()
				person(identity.User{}, own, work)
				ofBob, _, _ := fresh()
				bob := person(identity.User{}, ofBob)
				proof := w.proofs.made(bob, work)
				detail = &identitypb.IdentifierHeldDetails{ProofId: proof, Steps: []*identitypb.ProofStep{{
					AnyOf: []*identitypb.WayOption{{
						Way: identitypb.Way_WAY_EMAIL_CODE, Name: identity.WayEmailCode, IdentifierId: own.ID,
					}},
				}}}
				return w.addsBy(t, bob, proof)
			},
		},
		{
			name: "a proof of no name", code: connect.CodeInvalidArgument, reason: refusal.IdentifierNotProved,
			ask: func() error {
				own, _, _ := fresh()
				return w.adds(t, person(identity.User{}, own))
			},
		},
		{
			name: "one number too many", code: connect.CodeResourceExhausted, reason: refusal.IdentifierTooMany,
			ways: func(ways *identity.ProjectWays) { ways.MaxPhones = 1 },
			ask: func() error {
				own, _, number := fresh()
				_, _, another := fresh()
				return w.adds(t, person(identity.User{}, own, number), another)
			},
		},
		{
			name: "an address that may be an employer's", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierNotOwn,
			ways: func(ways *identity.ProjectWays) { ways.OwnAddresses = "public_mail" },
			ask: func() error {
				own, _, _ := fresh()
				another, _, _ := fresh()
				return w.adds(t, person(identity.User{}, own), another)
			},
		},
		{
			name: "the only way in", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierLastWay,
			ask: func() error {
				own, _, _ := fresh()
				return w.removes(t, person(identity.User{}, own), own.ID)
			},
		},
		{
			name: "a place hangs on it", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierHoldsPlace,
			ask: func() error {
				own, work, _ := fresh()
				alice := person(identity.User{}, own, work)
				w.rows.place(w.ctx, t, acme, alice, work.ID, identity.RoleMember)
				return w.removes(t, alice, work.ID)
			},
		},
		{
			name: "nobody offered it", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierNotOffered,
			ask: func() error {
				own, _, _ := fresh()
				return w.updates(t, person(identity.User{}, own),
					&identitypb.UpdateIdentifierRequest{IdentifierId: own.ID, Accept: new(true)})
			},
		},
		{
			name: "no change asked", code: connect.CodeInvalidArgument, reason: refusal.IdentifierChangeInvalid,
			ask: func() error {
				own, _, _ := fresh()
				return w.updates(t, person(identity.User{}, own), &identitypb.UpdateIdentifierRequest{IdentifierId: own.ID})
			},
		},
		{
			name: "found by an address", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierChangeInvalid,
			ask: func() error {
				own, _, _ := fresh()
				return w.updates(t, person(identity.User{}, own),
					&identitypb.UpdateIdentifierRequest{IdentifierId: own.ID, Findable: new(true)})
			},
		},
		{
			name: "no company to ask", code: connect.CodeFailedPrecondition, reason: refusal.IdentifierReleaseNotAskable,
			ask: func() error {
				own, _, _ := fresh()
				return w.updates(t, person(identity.User{}, own),
					&identitypb.UpdateIdentifierRequest{IdentifierId: own.ID, AskRelease: new(true)})
			},
		},
		{
			name: "asking by a number this session did not prove", code: connect.CodePermissionDenied,
			reason: refusal.IdentifierReleaseUnproved,
			ask: func() error {
				_, work, number := fresh()
				alice := person(identity.User{}, work, number)
				w.countsAs(w.ctx, t, acme, alice, number.ID)
				return w.updates(t, alice, &identitypb.UpdateIdentifierRequest{IdentifierId: number.ID, AskRelease: new(true)})
			},
		},
		{
			name: "an account that is not there", code: connect.CodeNotFound, reason: refusal.AccountUnknown,
			ask: func() error {
				own, _, _ := fresh()
				return w.adds(t, identity.NewID(), own)
			},
		},
		{
			name: "the address a company gave the account it made", code: connect.CodeFailedPrecondition,
			reason: refusal.AccountOfCompany,
			ask: func() error {
				_, work, _ := fresh()
				bob, given := w.madeHuman(w.ctx, t, work.Address)
				return w.removes(t, bob, given)
			},
		},
		{
			name: "merged", code: connect.CodeFailedPrecondition, reason: refusal.AccountMerged,
			ask: func() error {
				own, _, _ := fresh()
				return mainOf(identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: person(identity.User{}, own)})
			},
		},
		{
			name: "about to be deleted", code: connect.CodeFailedPrecondition, reason: refusal.AccountDeletionWaits,
			ask: func() error {
				return mainOf(identity.User{Status: identity.StatusPendingDeletion, DeletionScheduledAtMs: adminCallsNowMs + 1})
			},
		},
		{
			name: "switched off", code: connect.CodeFailedPrecondition, reason: refusal.AccountStateUnsuited,
			ask: func() error { return mainOf(identity.User{Status: identity.StatusDeactivated}) },
		},
	} {
		detail = nil
		w.project = identifierCallsProject(w.ctx)
		if tt.ways != nil {
			tt.ways(&w.project.Ways)
		}
		err := tt.ask()
		reached[tt.reason] = true

		var refused *connect.Error
		require.ErrorAs(t, err, &refused, tt.name)
		assert.Equal(t, tt.code.String(), refused.Code().String(), tt.name)
		assert.Equal(t, string(tt.reason), w.reason, tt.name)
		assert.NotEmpty(t, refused.Message(), tt.name)
		for _, secret := range []string{"@", "+1555"} {
			assert.NotContains(t, refused.Message(), secret, tt.name)
		}
		if detail == nil {
			assert.Empty(t, refused.Details(), tt.name)
			continue
		}
		require.Len(t, refused.Details(), 1, tt.name)
		got, err := refused.Details()[0].Value()
		require.NoError(t, err, tt.name)
		callsSame(t, detail, got)
	}

	for _, entry := range refusal.Catalog() {
		// What was typed is read by the calls that prove it, so none of these says that it is malformed.
		if strings.HasPrefix(string(entry.Reason), "identifier_") && entry.Reason != refusal.IdentifierInvalid {
			assert.True(t, reached[entry.Reason], "nothing here is refused as %s", entry.Reason)
		}
	}
}
