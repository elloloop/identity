package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/store"
)

func TestSenderToProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[message.Sender]()
	written := senderToProto(filled)
	callsAllSet(t, written)
	callsAllArrive(t, filled, func(s message.Sender) proto.Message { return senderToProto(s) })
	require.Len(t, written.GetFindings(), 1)
	callsAllSet(t, written.GetFindings()[0])
	callsAllArrive(t, filled.Findings[0], func(f message.Finding) proto.Message {
		return senderToProto(message.Sender{Findings: []message.Finding{f}})
	})

	for name, c := range map[string]struct {
		sender message.Sender
		want   *identitypb.Sender
	}{
		"ready, with four findings in their order": {
			message.Sender{
				Address: "hello@acme.example", Name: "Acme", ReplyTo: "help@acme.example", State: message.SenderReady,
				UsedNow: message.FromProject, CheckedAtMs: 1_700_000_000_123,
				Findings: []message.Finding{
					{Record: "ownership", OK: true, Found: "one", Wanted: "one"},
					{Record: "spf", OK: true, Found: "two", Wanted: "two"},
					{Record: "dkim", OK: true, Found: "three", Wanted: "three"},
					{Record: "dmarc", OK: true, Found: "four", Wanted: "four"},
				},
			},
			&identitypb.Sender{
				Address: "hello@acme.example", Name: "Acme", ReplyTo: "help@acme.example", State: "ready", UsedNow: "project",
				CheckedAt: &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 123_000_000},
				Findings: []*identitypb.SenderFinding{
					{Record: "ownership", Ok: true, Found: "one", Wanted: "one"},
					{Record: "spf", Ok: true, Found: "two", Wanted: "two"},
					{Record: "dkim", Ok: true, Found: "three", Wanted: "three"},
					{Record: "dmarc", Ok: true, Found: "four", Wanted: "four"},
				},
			},
		},
		"a record is missing": {
			message.Sender{
				Address: "hello@acme.example", State: message.SenderNotReady, UsedNow: message.FromHost, CheckedAtMs: 1000,
				Findings: []message.Finding{{Record: "spf", Wanted: "acme.example v=spf1 include:mail.example.com ~all"}},
			},
			&identitypb.Sender{
				Address: "hello@acme.example", State: "not_ready", UsedNow: "host", CheckedAt: &timestamppb.Timestamp{Seconds: 1},
				Findings: []*identitypb.SenderFinding{{Record: "spf", Wanted: "acme.example v=spf1 include:mail.example.com ~all"}},
			},
		},
		"none named, so nothing was found and at no time": {
			message.Sender{State: message.SenderNone, UsedNow: message.FromNone},
			&identitypb.Sender{State: "none", UsedNow: "none"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, senderToProto(c.sender))
		})
	}
}

func TestOutcomeOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		outcome identitypb.DeliveryOutcome
		want    string
	}{
		"it came back":                {identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED, message.Bounced},
		"its reader did not want it":  {identitypb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED, message.Complained},
		"none":                        {identitypb.DeliveryOutcome_DELIVERY_OUTCOME_UNSPECIFIED, ""},
		"one that no contract has":    {99, ""},
		"one below those of the list": {-1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, outcomeOf(c.outcome))
		})
	}

	// One that the contract gets later must be given a meaning here, or every report with it is refused.
	for number, name := range identitypb.DeliveryOutcome_name {
		outcome := identitypb.DeliveryOutcome(number)
		assert.Equal(t, outcome == identitypb.DeliveryOutcome_DELIVERY_OUTCOME_UNSPECIFIED, outcomeOf(outcome) == "", name)
	}
}

func TestHelpToProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.HelpRequest]()
	filled.Status = store.HelpResolved
	callsAllSet(t, helpToProto(filled))
	callsAllArrive(t, filled, func(r store.HelpRequest) proto.Message { return helpToProto(r) },
		// The list is one project's, and whoever reads it knows which.
		"ProjectID")

	for name, c := range map[string]struct {
		request store.HelpRequest
		want    *identitypb.AdminHelpRequest
	}{
		"it waits, so it ended at no time": {
			store.HelpRequest{ID: "one", Email: "alice@acme.example", Status: store.HelpPending, CreatedAtMs: 1500},
			&identitypb.AdminHelpRequest{
				Id: "one", Email: "alice@acme.example", Status: identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_PENDING,
				CreatedAt: &timestamppb.Timestamp{Seconds: 1, Nanos: 500_000_000},
			},
		},
		"resolved": {
			store.HelpRequest{
				ID: "two", Email: "bob@acme.example", Reason: "A new phone.", SourceIP: "192.0.2.1", UserAgent: "a browser",
				Status: store.HelpResolved, ResolvedBy: "olivia", ResolutionNotes: "Sent a link.", ResolvedAtMs: 3000, CreatedAtMs: 1000,
			},
			&identitypb.AdminHelpRequest{
				Id: "two", Email: "bob@acme.example", Reason: "A new phone.", SourceIp: "192.0.2.1", UserAgent: "a browser",
				Status: identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_RESOLVED, ResolvedBy: "olivia", ResolutionNotes: "Sent a link.",
				ResolvedAt: &timestamppb.Timestamp{Seconds: 3}, CreatedAt: &timestamppb.Timestamp{Seconds: 1},
			},
		},
		"rejected": {
			store.HelpRequest{ID: "three", Status: store.HelpRejected, ResolvedBy: "olivia", ResolvedAtMs: 3000, CreatedAtMs: 1000},
			&identitypb.AdminHelpRequest{
				Id: "three", Status: identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED, ResolvedBy: "olivia",
				ResolvedAt: &timestamppb.Timestamp{Seconds: 3}, CreatedAt: &timestamppb.Timestamp{Seconds: 1},
			},
		},
		"in a state that no contract has": {
			store.HelpRequest{ID: "four", Status: "lost", CreatedAtMs: 1000},
			&identitypb.AdminHelpRequest{Id: "four", CreatedAt: &timestamppb.Timestamp{Seconds: 1}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, helpToProto(c.request))
		})
	}
}

func TestHelpStatusOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		status identitypb.HelpRequestStatus
		want   string
	}{
		"waits":                    {identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_PENDING, store.HelpPending},
		"resolved":                 {identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_RESOLVED, store.HelpResolved},
		"rejected":                 {identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED, store.HelpRejected},
		"no filter":                {identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_UNSPECIFIED, ""},
		"one that no contract has": {99, "99"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, helpStatusOf(c.status))
		})
	}

	// Each state is listed by the word it is shown as.
	for number, name := range identitypb.HelpRequestStatus_name {
		status := identitypb.HelpRequestStatus(number)
		assert.Equal(t, status, helpRequestStatusToProto(helpStatusOf(status)), name)
	}
}
