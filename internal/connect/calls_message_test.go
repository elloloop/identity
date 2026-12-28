package connect

import (
	"context"
	"errors"
	"math"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// messageCallsFake answers what a test gives it, and keeps what the last call came with: the project of its context,
// and then its arguments.
type messageCallsFake struct {
	sender  message.Sender
	page    message.HelpPage
	request store.HelpRequest
	err     error

	got []any
}

func (f *messageCallsFake) keep(ctx context.Context, arguments ...any) {
	f.got = append([]any{identity.ProjectOf(ctx).ID}, arguments...)
}

func (f *messageCallsFake) CheckSender(ctx context.Context, projectID string) (message.Sender, error) {
	f.keep(ctx, projectID)
	return f.sender, f.err
}

func (f *messageCallsFake) Undelivered(ctx context.Context, projectID, messageID, outcome, detail string) error {
	f.keep(ctx, projectID, messageID, outcome, detail)
	return f.err
}

func (f *messageCallsFake) ReportInvitation(ctx context.Context, token string) error {
	f.keep(ctx, token)
	return f.err
}

func (f *messageCallsFake) AskHelp(ctx context.Context, address, reason string) error {
	f.keep(ctx, address, reason)
	return f.err
}

func (f *messageCallsFake) ListHelp(ctx context.Context, status, cursor string, limit int) (message.HelpPage, error) {
	f.keep(ctx, status, cursor, limit)
	return f.page, f.err
}

func (f *messageCallsFake) CloseHelp(ctx context.Context, id string, reject bool, notes string) (store.HelpRequest, error) {
	f.keep(ctx, id, reject, notes)
	return f.request, f.err
}

// messageCallsIn is a context in the project "acme".
func messageCallsIn(t *testing.T) context.Context {
	t.Helper()
	return identity.WithProject(t.Context(), identity.Project{ID: "acme"})
}

// messageCallsRefused checks that a call was refused, and answered nothing beside that.
func messageCallsRefused[A any](t *testing.T, res *connect.Response[A], err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	assert.Nil(t, res)
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code.String(), refused.Code.String())
	assert.Equal(t, reason, refused.Reason)
}

// messageCallsInvitations knows no invitation.
type messageCallsInvitations struct {
	message.Invitations
	asked []string
}

func (i *messageCallsInvitations) Named(_ context.Context, token string) (*identity.TenantInvitation, error) {
	i.asked = append(i.asked, token)
	return nil, nil
}

func TestCheckSenderCall(t *testing.T) {
	t.Parallel()
	ctx := messageCallsIn(t)
	service := &messageCallsFake{sender: message.Sender{
		Address: "hello@acme.example", Name: "Acme", State: message.SenderNotReady, UsedNow: message.FromNone, CheckedAtMs: 1000,
		Findings: []message.Finding{
			{Record: "ownership", OK: true}, {Record: "spf"}, {Record: "dkim"}, {Record: "dkim", OK: true}, {Record: "dmarc", OK: true},
		},
	}}

	res, err := messageCalls{messages: service}.CheckSender(ctx, connect.NewRequest(&identitypb.CheckSenderRequest{ProjectId: "beta"}))
	require.NoError(t, err)
	assert.Equal(t, []any{"acme", "beta"}, service.got)
	callsSame(t, senderToProto(service.sender), res.Msg.GetSender())
	var records []string
	for _, finding := range res.Msg.GetSender().GetFindings() {
		records = append(records, finding.GetRecord())
	}
	assert.Equal(t, []string{"ownership", "spf", "dkim", "dkim", "dmarc"}, records)

	service.err = identity.Refuse(connect.CodeUnavailable, refusal.SenderLookupFailed, "Try again in a minute.")
	res, err = messageCalls{messages: service}.CheckSender(ctx, connect.NewRequest(&identitypb.CheckSenderRequest{}))
	messageCallsRefused(t, res, err, connect.CodeUnavailable, refusal.SenderLookupFailed)
}

func TestReportDeliveryCall(t *testing.T) {
	t.Parallel()
	ctx := messageCallsIn(t)
	for name, c := range map[string]struct {
		outcome identitypb.DeliveryOutcome
		want    string
	}{
		"it came back":               {identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED, message.Bounced},
		"its reader did not want it": {identitypb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED, message.Complained},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// The service says nothing of whether it knows the message, so neither does the answer.
			service := &messageCallsFake{}
			res, err := messageCalls{messages: service}.ReportDelivery(ctx, connect.NewRequest(&identitypb.ReportDeliveryRequest{
				ProjectId: "beta", MessageId: "<one@acme.example>", Outcome: c.outcome, Detail: "550 no such mailbox",
			}))
			require.NoError(t, err)
			assert.Equal(t, []any{"acme", "beta", "<one@acme.example>", c.want, "550 no such mailbox"}, service.got)
			callsSame(t, &identitypb.ReportDeliveryResponse{}, res.Msg)
		})
	}

	// These are refused before anything is read, by the service itself.
	calls := messageCalls{messages: message.New(message.Deps{Log: zap.NewNop()})}
	for name, report := range map[string]*identitypb.ReportDeliveryRequest{
		"no outcome":                         {MessageId: "one"},
		"an outcome this server knows not":   {MessageId: "one", Outcome: 99},
		"no message":                         {Outcome: identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED},
		"something that no message is named": {MessageId: "one two", Outcome: identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			res, err := calls.ReportDelivery(ctx, connect.NewRequest(report))
			messageCallsRefused(t, res, err, connect.CodeInvalidArgument, refusal.DeliveryReport)
		})
	}

	t.Run("what goes wrong is no answer", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is away")
		res, err := messageCalls{messages: &messageCallsFake{err: broken}}.ReportDelivery(ctx, connect.NewRequest(&identitypb.ReportDeliveryRequest{}))
		require.ErrorIs(t, err, broken)
		assert.Nil(t, res)
	})
}

func TestReportInvitationCall(t *testing.T) {
	t.Parallel()
	const token = "the-token-of-an-invitation"
	ctx := messageCallsIn(t)
	service := &messageCallsFake{}
	known, err := messageCalls{messages: service}.ReportInvitation(ctx, connect.NewRequest(&identitypb.ReportInvitationRequest{Token: token}))
	require.NoError(t, err)
	assert.Equal(t, []any{"acme", token}, service.got)
	callsSame(t, &identitypb.ReportInvitationResponse{}, known.Msg)

	core, logs := observer.New(zapcore.DebugLevel)
	invitations := &messageCallsInvitations{}
	calls := messageCalls{messages: message.New(message.Deps{Invitations: invitations, Log: zap.New(core)})}
	unknown, err := calls.ReportInvitation(ctx, connect.NewRequest(&identitypb.ReportInvitationRequest{Token: token}))
	require.NoError(t, err)
	assert.Equal(t, []string{token}, invitations.asked)
	callsSame(t, known.Msg, unknown.Msg)
	assert.NotContains(t, memberCallsWritten(t, logs), token)

	none, err := calls.ReportInvitation(ctx, connect.NewRequest(&identitypb.ReportInvitationRequest{}))
	messageCallsRefused(t, none, err, connect.CodeInvalidArgument, refusal.InvitationTokenNone)
	assert.Len(t, invitations.asked, 1, "no token is looked for")
}

func TestRequestAdminHelpCall(t *testing.T) {
	t.Parallel()
	ctx := messageCallsIn(t)
	service := &messageCallsFake{}
	res, err := messageCalls{messages: service}.RequestAdminHelp(ctx, connect.NewRequest(&identitypb.RequestAdminHelpRequest{
		Email: "Alice@acme.example", Reason: "I have a new phone.",
	}))
	require.NoError(t, err)
	assert.Equal(t, []any{"acme", "Alice@acme.example", "I have a new phone."}, service.got)
	callsSame(t, &identitypb.RequestAdminHelpResponse{}, res.Msg)

	// The service has no database here, so it cannot have looked whose address it is: it answers everybody the same,
	// whether or not there is an account.
	core, logs := observer.New(zapcore.DebugLevel)
	calls := messageCalls{messages: message.New(message.Deps{Log: zap.New(core)})}
	for _, address := range []string{"alice@acme.example", "nobody@acme.example"} {
		res, err := calls.RequestAdminHelp(ctx, connect.NewRequest(&identitypb.RequestAdminHelpRequest{Email: address}))
		require.NoError(t, err, address)
		callsSame(t, &identitypb.RequestAdminHelpResponse{}, res.Msg)
	}
	assert.Empty(t, logs.All())

	for _, address := range []string{"", "alice"} {
		res, err := calls.RequestAdminHelp(ctx, connect.NewRequest(&identitypb.RequestAdminHelpRequest{Email: address, Reason: "I cannot sign in."}))
		messageCallsRefused(t, res, err, connect.CodeInvalidArgument, refusal.HelpAddressInvalid)
	}
}

func TestListHelpRequestsCall(t *testing.T) {
	t.Parallel()
	ctx := messageCallsIn(t)
	newest := store.HelpRequest{ID: "two", Email: "bob@acme.example", Status: store.HelpPending, CreatedAtMs: 2000}
	oldest := store.HelpRequest{ID: "one", Email: "alice@acme.example", Status: store.HelpResolved, ResolvedAtMs: 3000, CreatedAtMs: 1000}

	for name, c := range map[string]struct {
		asks *identitypb.ListHelpRequestsRequest
		got  []any
		page message.HelpPage
		want *identitypb.ListHelpRequestsResponse
	}{
		"a filter, a cursor and a limit": {
			asks: &identitypb.ListHelpRequestsRequest{
				StatusFilter: identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED, Cursor: "after this", Limit: 20,
			},
			got:  []any{"acme", store.HelpRejected, "after this", 20},
			want: &identitypb.ListHelpRequestsResponse{},
		},
		"no filter is every state, in the order they came": {
			asks: &identitypb.ListHelpRequestsRequest{},
			got:  []any{"acme", "", "", 0},
			page: message.HelpPage{Requests: []store.HelpRequest{newest, oldest}, Next: "the next page", Pending: 7},
			want: &identitypb.ListHelpRequestsResponse{
				Requests: []*identitypb.AdminHelpRequest{helpToProto(newest), helpToProto(oldest)}, NextCursor: "the next page", PendingCount: 7,
			},
		},
		"more wait than the answer can say": {
			asks: &identitypb.ListHelpRequestsRequest{},
			got:  []any{"acme", "", "", 0},
			page: message.HelpPage{Pending: math.MaxInt32 + 1},
			want: &identitypb.ListHelpRequestsResponse{PendingCount: math.MaxInt32},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service := &messageCallsFake{page: c.page}
			res, err := messageCalls{messages: service}.ListHelpRequests(ctx, connect.NewRequest(c.asks))
			require.NoError(t, err)
			assert.Equal(t, c.got, service.got)
			callsSame(t, c.want, res.Msg)
		})
	}

	t.Run("a state this server knows not", func(t *testing.T) {
		t.Parallel()
		calls := messageCalls{messages: message.New(message.Deps{Log: zap.NewNop()})}
		res, err := calls.ListHelpRequests(ctx, connect.NewRequest(&identitypb.ListHelpRequestsRequest{StatusFilter: 99}))
		messageCallsRefused(t, res, err, connect.CodeInvalidArgument, refusal.HelpStatusInvalid)
	})
}

func TestResolveHelpRequestCall(t *testing.T) {
	t.Parallel()
	ctx := messageCallsIn(t)
	for name, c := range map[string]struct {
		reject bool
		status string
	}{
		"resolved": {false, store.HelpResolved},
		"rejected": {true, store.HelpRejected},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service := &messageCallsFake{request: store.HelpRequest{
				ID: "one", Email: "alice@acme.example", Status: c.status, ResolvedBy: "olivia", ResolutionNotes: "We spoke.",
				ResolvedAtMs: 2000, CreatedAtMs: 1000,
			}}
			res, err := messageCalls{messages: service}.ResolveHelpRequest(ctx, connect.NewRequest(&identitypb.ResolveHelpRequestRequest{
				RequestId: "one", Reject: c.reject, ResolutionNotes: "We spoke.",
			}))
			require.NoError(t, err)
			assert.Equal(t, []any{"acme", "one", c.reject, "We spoke."}, service.got)
			callsSame(t, helpToProto(service.request), res.Msg.GetRequest())
		})
	}

	for name, refused := range map[string]*identity.Refusal{
		"none such":      identity.Refuse(connect.CodeNotFound, refusal.HelpRequestUnknown, "There is none."),
		"closed already": identity.Refuse(connect.CodeFailedPrecondition, refusal.HelpRequestClosed, "It was closed."),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			service := &messageCallsFake{err: refused}
			res, err := messageCalls{messages: service}.ResolveHelpRequest(ctx, connect.NewRequest(&identitypb.ResolveHelpRequestRequest{RequestId: "one"}))
			messageCallsRefused(t, res, err, refused.Code, refused.Reason)
		})
	}
}
