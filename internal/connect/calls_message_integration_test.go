package connect

import (
	"context"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
)

const (
	messageCallsSecret = "the-secret-of-a-credential"
	// messageCallsAtMs is when everything here happens.
	messageCallsAtMs = 1_700_000_000_000
)

// messageCallsWorld is a server that takes reports about mail, with the gate in front of it, and the service that
// sends that mail.
type messageCallsWorld struct {
	*gateCallsWorld
	client   identityconnect.IdentityServiceClient
	messages *message.Service
	relay    *messageCallsRelay
	// sending is the product with a name and an address its mail leaves under.
	sending context.Context
}

// messageCallsServed answers the calls about messages, and no other.
type messageCallsServed struct {
	unbuilt
	messageCalls
}

func newMessageCallsWorld(t *testing.T, db *store.DB) *messageCallsWorld {
	t.Helper()
	w := &messageCallsWorld{gateCallsWorld: newGateCallsWorld(t, db), relay: &messageCallsRelay{}}
	w.sending = identity.WithProject(w.product, identity.Project{
		ID: identity.ProjectOf(w.product).ID, Look: identity.ProjectLook{Source: "host_default", Name: "Acme", DefaultLanguage: "en"},
	})
	log := zap.NewNop()

	meters, err := message.NewMeters(metricnoop.NewMeterProvider())
	require.NoError(t, err)
	w.messages = message.New(message.Deps{
		DB: db, Outgoing: store.NewOutgoingMessages(db), Recipients: store.NewRecipients(db),
		Undeliverable: store.NewUndeliverableAddresses(db), Senders: store.NewSenderDomains(db),
		Events: w.events, Projects: gateCallsProjects{}, Mail: w.relay, Words: messageCallsWords{}, Digests: messageCallsDigests{},
		Relay: message.Relay{From: "no-reply@example.com", Delivers: true}, Key: []byte("the key of this server"), Meters: meters,
		Now: func() int64 { return messageCallsAtMs }, Log: log,
	})

	gateMeters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: db, Reads: store.NewGateReads(db), PlatformAdmins: store.NewPlatformAdmins(db), Sessions: gateCallsSessions{},
		Passwords: gateCallsPasswords{db}, Accounts: gateCallsAccounts{db: db}, Projects: gateCallsProjects{}, Events: w.events,
		Asks: identity.Asks, Host: w.host, Meters: gateMeters, Log: log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: gateCallsProjects{}, Offers: gateCallsOffers{}, Log: log})
	_, handler := identityconnect.NewIdentityServiceHandler(
		messageCallsServed{messageCalls: messageCalls{messages: w.messages}}, connect.WithInterceptors(edge))
	server := httptest.NewServer(w.verified(handler))
	t.Cleanup(server.Close)
	w.client = identityconnect.NewIdentityServiceClient(server.Client(), server.URL)
	return w
}

// credential gives the project of ctx a machine credential, and returns the key that is sent.
func (w *messageCallsWorld) credential(ctx context.Context, t *testing.T, kind, status string) string {
	t.Helper()
	publicID := identity.NewID()
	_, err := w.db.Exec(ctx, `
		INSERT INTO project_credentials (id, project_id, kind, public_id, secret_hash, status, created_at_ms)
		VALUES ($2, $1, $3, $2, encode(sha256(convert_to($4, 'UTF8')), 'hex'), $5, 1)`,
		identity.ProjectOf(ctx).ID, publicID, kind, messageCallsSecret, status)
	require.NoError(t, err)
	return publicID + "." + messageCallsSecret
}

// code sends a code to an address, as a sign-in does.
func (w *messageCallsWorld) code(address string) (identity.Outgoing, error) {
	return w.messages.Now(w.sending, "sign_in_code", identity.Told{Typed: address, Language: "en"}, map[string]string{"code": "123456"})
}

// goesOut checks that a code to an address leaves, and returns the id its relay knows it by.
func (w *messageCallsWorld) goesOut(t *testing.T, address string) string {
	t.Helper()
	before := len(w.relay.taken())
	_, err := w.code(address)
	require.NoError(t, err)
	taken := w.relay.taken()
	require.Len(t, taken, before+1)
	assert.Equal(t, address, taken[before].To)
	require.NotEmpty(t, taken[before].ID)
	return taken[before].ID
}

// report tells the server that a message came back. token and key are what the request comes with, and header is where
// the key is.
func (w *messageCallsWorld) report(t *testing.T, token, header, key string, msg *identitypb.ReportDeliveryRequest) (*identitypb.ReportDeliveryResponse, error) {
	t.Helper()
	req := gateCallsRequest(token, msg)
	if key != "" {
		req.Header().Set(header, key)
	}
	res, err := w.client.ReportDelivery(t.Context(), req)
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// messageCallsRelay takes every mail and keeps it.
type messageCallsRelay struct {
	mu   sync.Mutex
	sent []email.Message
}

func (r *messageCallsRelay) Send(_ context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, m)
	return nil
}

func (r *messageCallsRelay) Route(context.Context) (string, error) { return message.FromHost, nil }

func (r *messageCallsRelay) taken() []email.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sent)
}

// messageCallsWords draws a message with its code and nothing else.
type messageCallsWords struct{ message.Words }

func (messageCallsWords) Draw(_ context.Context, m identity.Outgoing, secret map[string]string) (identity.Drawn, error) {
	return identity.Drawn{From: m.SentFrom, Subject: "Your code", Text: secret["code"], Language: m.Language}, nil
}

// messageCallsDigests is of a project that keeps addresses as they are.
type messageCallsDigests struct{}

func (messageCallsDigests) Digests(context.Context, string) ([][]byte, error) { return nil, nil }

func TestAReportedBounceRefusesTheNextCode(t *testing.T) {
	t.Parallel()
	const alice, bob, reporter = "alice@acme.example", "bob@acme.example", "delivery_reporter"
	db, _ := storetest.New(t)
	w := newMessageCallsWorld(t, db)
	product, other := identity.ProjectOf(w.product).ID, identity.ProjectOf(w.other).ID
	id := w.goesOut(t, alice)
	bounced := func(projectID string) *identitypb.ReportDeliveryRequest {
		return &identitypb.ReportDeliveryRequest{
			// A relay names a mail by its Message-ID, which has the id in it.
			ProjectId: projectID, MessageId: "<" + id + "@example.com>",
			Outcome: identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED, Detail: "550 5.1.1 no such mailbox",
		}
	}
	key := w.credential(w.product, t, reporter, "active")
	ofOther := w.credential(w.other, t, reporter, "active")
	classifier := w.credential(w.product, t, "account_classifier", "active")

	// The caller of each is refused before anything is read of the message, so the next code goes out. They run one
	// after the other, as the reason is that of the last call.
	for _, c := range []struct {
		name, token, header, key string
		reason                   refusal.Reason
	}{
		{name: "an admin who is signed in", token: gateCallsAdmin, reason: refusal.CredentialNeeded},
		{name: "nobody", reason: refusal.MissingBearer},
		{name: "a credential for something else", header: DeliveryReporterKeyHeader, key: classifier, reason: refusal.CredentialRefused},
		{name: "a credential for something else, where it belongs", header: AccountClassifierKeyHeader, key: classifier, reason: refusal.MissingBearer},
		{name: "one of another project", header: DeliveryReporterKeyHeader, key: ofOther, reason: refusal.CredentialRefused},
		{name: "one with another secret", header: DeliveryReporterKeyHeader, key: key + "-", reason: refusal.CredentialRefused},
		{
			name: "one that was revoked", header: DeliveryReporterKeyHeader, key: w.credential(w.product, t, reporter, "revoked"),
			reason: refusal.CredentialRefused,
		},
		{
			name: "one of another project, beside an admin who is signed in", token: gateCallsAdmin, header: DeliveryReporterKeyHeader,
			key: ofOther, reason: refusal.CredentialRefused,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := w.report(t, c.token, c.header, c.key, bounced(product))
			w.refused(t, err, connect.CodeUnauthenticated, c.reason)
			w.goesOut(t, alice)
		})
	}

	t.Run("one of another project, in that project", func(t *testing.T) {
		for _, named := range []string{"", other} {
			answer, err := w.report(t, "", DeliveryReporterKeyHeader, ofOther, bounced(named))
			require.NoError(t, err)
			gateCallsSame(t, &identitypb.ReportDeliveryResponse{}, answer)
			w.goesOut(t, alice)
		}
	})

	t.Run("the relay itself", func(t *testing.T) {
		answer, err := w.report(t, "", DeliveryReporterKeyHeader, key, bounced(product))
		require.NoError(t, err)
		gateCallsSame(t, &identitypb.ReportDeliveryResponse{}, answer)

		before := len(w.relay.taken())
		_, err = w.code(alice)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, connect.CodeFailedPrecondition.String(), refused.Code.String())
		assert.Equal(t, refusal.AddressUnreachable, refused.Reason)
		detail, is := refused.Detail.(*identitypb.AddressUnreachableDetails)
		require.True(t, is, "%T", refused.Detail)
		assert.Equal(t, time.UnixMilli(messageCallsAtMs).Add(24*time.Hour).UTC(), detail.GetTryAgainAt().AsTime())
		assert.Len(t, w.relay.taken(), before)
		w.goesOut(t, bob)
	})
}
