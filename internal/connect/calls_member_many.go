package connect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	// mostRows is how many people one call invites.
	mostRows = 100
	// rowsBeginFor is how long into a call a row may still begin. The mail of one row takes up to 20 seconds to hand over,
	// and the server gives no answer after 30: one that came too late would take every code to hand over with it.
	rowsBeginFor = 8 * time.Second
)

// rowGate is what a call for many people needs of the edge: to ask the gate about each row as about a call of its own,
// and to say what a row is refused with as the contract says it. *Edge serves it.
type rowGate interface {
	Again(ctx context.Context, call string, msg proto.Message) (context.Context, error)
	Answer(ctx context.Context, err error) error
}

var _ rowGate = (*Edge)(nil)

// CreateTenantInvitations does for each of its rows what CreateTenantInvitation does, one after the other and in their
// order. The gate is asked about every row, so whoever loses the right to invite halfway invites nobody after that.
//
// A row that is refused has its refusal in the answer, and the others go on. Where the call takes too long, the rows
// that are left say so instead of being begun. A repeat of the call finds what was made and does the rest.
func (c memberCalls) CreateTenantInvitations(ctx context.Context, req *connect.Request[identitypb.CreateTenantInvitationsRequest]) (*connect.Response[identitypb.CreateTenantInvitationsResponse], error) {
	rows := req.Msg.GetInvitations()
	if len(rows) == 0 || len(rows) > mostRows {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
			"invitations are 1 to "+strconv.Itoa(mostRows)+" in one call")
	}
	begins, stop := context.WithTimeout(ctx, rowsBeginFor)
	defer stop()
	before := rowsBefore{ids: map[string]bool{}, made: map[string]bool{}}
	answer := &identitypb.CreateTenantInvitationsResponse{Results: make([]*identitypb.TenantInvitationResult, len(rows))}
	for i, row := range rows {
		switch {
		case ctx.Err() != nil: // Nobody waits for the answer any more.
			return nil, ctx.Err()
		case begins.Err() != nil:
			answer.Results[i] = &identitypb.TenantInvitationResult{
				Code: connect.CodeDeadlineExceeded.String(), Message: "There was no time left for this row. Send the call again.",
			}
		default:
			answer.Results[i] = c.inviteRow(ctx, req.Msg.GetTenantId(), row, before)
		}
	}
	return unstored(answer), nil
}

// inviteRow does one row of a call for many people, and answers what was made or why it was not.
func (c memberCalls) inviteRow(ctx context.Context, tenantID string, row *identitypb.CreateTenantInvitationRequest, before rowsBefore) *identitypb.TenantInvitationResult {
	if err := before.allow(tenantID, row); err != nil {
		return c.refusedRow(ctx, row, err)
	}
	// The gate and the digest of the request both read the tenant from the row, whether or not it was left out there.
	row = proto.CloneOf(row)
	row.TenantId = tenantID
	ctx, err := c.rows.Again(ctx, shortName(identityv1connect.IdentityServiceCreateTenantInvitationProcedure), row)
	if err != nil {
		return c.refusedRow(ctx, row, err)
	}
	made, err := c.invite(ctx, row)
	if err != nil {
		return c.refusedRow(ctx, row, err)
	}
	_, who := rowIsFor(row)
	before.made[who] = true
	return &identitypb.TenantInvitationResult{Made: made}
}

// refusedRow says why a row was not done. ctx is what the row ran in.
func (c memberCalls) refusedRow(ctx context.Context, row *identitypb.CreateTenantInvitationRequest, err error) *identitypb.TenantInvitationResult {
	result := &identitypb.TenantInvitationResult{}
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		// A row has no room for the steps that would have it pass, so nobody goes to read them.
		err = refused.Until(nil)
		result.Reason, result.Field = string(refused.Reason), wrongField(row, refused)
	}
	// The line of the request says what became of the call. What became of a row has a line of its own.
	err = c.rows.Answer(observability.WithRequestOutcome(ctx, &observability.RequestOutcome{}), err)
	result.Code = connect.CodeOf(err).String()
	var said *connect.Error
	if errors.As(err, &said) {
		result.Message = said.Message()
	}
	return result
}

// rowsBefore is what the earlier rows of a call named: the ids of all of them, and whom those that were made are for.
type rowsBefore struct {
	ids  map[string]bool
	made map[string]bool
}

// allow refuses a row that is for another tenant than the call, one that could not be sent again, and one for somebody
// an earlier row was for: the newer link or code ends the older one, which is in the same answer.
func (b rowsBefore) allow(tenantID string, row *identitypb.CreateTenantInvitationRequest) error {
	id := row.GetClientRequestId()
	switch {
	case row.GetTenantId() != "" && row.GetTenantId() != tenantID:
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid, "tenant_id is not the one of the call")
	case id == "":
		return identity.Refuse(connect.CodeInvalidArgument, refusal.RequestIDInvalid, "client_request_id is missing, and each row has one of its own")
	case b.ids[id]:
		return identity.Refuse(connect.CodeAlreadyExists, refusal.RequestIDReused, "client_request_id is the one of an earlier row")
	}
	b.ids[id] = true
	if field, who := rowIsFor(row); b.made[who] {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid, field+" is that of an earlier row")
	}
	return nil
}

// rowIsFor says whom a row is for, and which field of it says so. An address is in the form in which one mailbox is one
// address: that of the account to make, or that of the person to invite. A child has none, and is known by their id.
func rowIsFor(row *identitypb.CreateTenantInvitationRequest) (field, who string) {
	switch name := strings.TrimSpace(row.GetAccountUsername()); {
	case row.GetManagedChildUserId() != "":
		return "managed_child_user_id", row.GetManagedChildUserId()
	case name != "":
		return "account_username", emailaddr.Canonicalize(name + "@" + row.GetAccountDomain())
	default:
		return "email", emailaddr.Canonicalize(row.GetEmail())
	}
}

// wrongField names the field of a row that a refusal is about. It is empty where no one field is wrong, as when a limit
// is reached.
func wrongField(row *identitypb.CreateTenantInvitationRequest, refused *identity.Refusal) string {
	who, _ := rowIsFor(row)
	switch refused.Reason {
	case refusal.GrantAboveCaller, refusal.NonHumanGrant, refusal.InvitationRoleInvalid, refusal.GuestsNotTaken:
		return "role"
	case refusal.InvitationNoteInvalid, refusal.NonHumanNote:
		return "note"
	case refusal.InvitationEndInvalid, refusal.PlaceEndInvalid:
		return "ends_at"
	case refusal.InvitationAddressInvalid, refusal.MadeDeliveryElsewhere, refusal.InvitationUnwanted,
		refusal.MailboxBehindLogin:
		return "email"
	case refusal.InvitationAddressUnkept, refusal.InvitationTooSoon, refusal.AddressKept:
		return who
	case refusal.MadeAccountInvalid:
		return wrongNameField(row)
	case refusal.MadeAccountRefused:
		if why, is := refused.Detail.(*identitypb.ManagedAccountRefusedDetails); is && why.GetReason() == identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED {
			return "account_domain"
		}
		return who
	case refusal.InvitationNotFound, refusal.NamedChildUnknown, refusal.PlaceAddressNotOwn:
		if row.GetManagedChildUserId() != "" {
			return "managed_child_user_id"
		}
		return ""
	}
	// What the gate, the id of a request and the look of a project refuse begins with the name of the field.
	first, _, _ := strings.Cut(refused.Say, " ")
	first = strings.TrimSuffix(first, ":")
	if row.ProtoReflect().Descriptor().Fields().ByName(protoreflect.Name(first)) == nil {
		return ""
	}
	return first
}

// wrongNameField names the field that makes a row no account a company could make.
func wrongNameField(row *identitypb.CreateTenantInvitationRequest) string {
	name, err := identity.HumanName(row.GetDisplayName())
	switch {
	case row.GetManagedChildUserId() != "":
		return "managed_child_user_id"
	case row.GetAccountUsername() == "":
		return "account_username"
	case err != nil || name == "":
		return "display_name"
	case strings.TrimSpace(row.GetAccountDomain()) == "":
		return "account_domain"
	default:
		return "account_username"
	}
}
