package connect

import (
	"strconv"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/store"
)

// senderToProto writes what a check of the sender found.
func senderToProto(s message.Sender) *identitypb.Sender {
	findings := make([]*identitypb.SenderFinding, len(s.Findings))
	for i, f := range s.Findings {
		findings[i] = &identitypb.SenderFinding{Record: f.Record, Ok: f.OK, Found: f.Found, Wanted: f.Wanted}
	}
	return &identitypb.Sender{
		Address: s.Address, Name: s.Name, ReplyTo: s.ReplyTo, State: s.State, UsedNow: s.UsedNow,
		Findings: findings, CheckedAt: optionalTimestamp(s.CheckedAtMs),
	}
}

// outcomeOf reads what a relay says became of a message. One this server does not know is empty, which is refused:
// it must not be taken for one of the others.
func outcomeOf(o identitypb.DeliveryOutcome) string {
	switch o {
	case identitypb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED:
		return message.Bounced
	case identitypb.DeliveryOutcome_DELIVERY_OUTCOME_COMPLAINED:
		return message.Complained
	default:
		return ""
	}
}

// helpToProto writes one request for help.
func helpToProto(r store.HelpRequest) *identitypb.AdminHelpRequest {
	return &identitypb.AdminHelpRequest{
		Id: r.ID, Email: r.Email, Reason: r.Reason, SourceIp: r.SourceIP, UserAgent: r.UserAgent,
		Status: helpRequestStatusToProto(r.Status), ResolvedBy: r.ResolvedBy, ResolutionNotes: r.ResolutionNotes,
		ResolvedAt: optionalTimestamp(r.ResolvedAtMs), CreatedAt: optionalTimestamp(r.CreatedAtMs),
	}
}

// helpStatusOf reads the state to list requests for help by. No filter is every state. One that is not in the contract
// is its number, which no request has as its state, so that it is refused and does not list everything.
func helpStatusOf(s identitypb.HelpRequestStatus) string {
	switch s {
	case identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_UNSPECIFIED:
		return ""
	case identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_PENDING:
		return store.HelpPending
	case identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_RESOLVED:
		return store.HelpResolved
	case identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED:
		return store.HelpRejected
	default:
		return strconv.Itoa(int(s))
	}
}
