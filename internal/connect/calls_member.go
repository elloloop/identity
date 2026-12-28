package connect

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/assurance"
)

// noteMost is how many characters the note of an invitation may have.
const noteMost = 280

// members is what the calls about places in companies need. *member.Service serves it.
type members interface {
	SendInvitation(ctx context.Context, p member.ToInvite) (member.Invited, error)
	AcceptByToken(ctx context.Context, token, proofID string) (member.Accepted, error)
	ShowInvitation(ctx context.Context, token string) (member.Shown, error)
	ListInvitations(ctx context.Context, p member.InvitationsAsked) (invitations []identity.TenantInvitation, next string, err error)
	RevokeInvitation(ctx context.Context, tenantID, invitationID string) (identity.TenantInvitation, error)
	SignUp(ctx context.Context, p member.ToSignUp) (member.Entered, error)
	AcceptInvitation(ctx context.Context, token, password, name string) (member.Entered, error)
	InviteUser(ctx context.Context, p member.ToWelcome) (member.Welcomed, error)
	InviteProjectUser(ctx context.Context, p member.ToWelcome) (member.Welcomed, error)
	ListMembers(ctx context.Context, p member.MembersAsked) (members []store.ListedMember, next string, err error)
	RemoveMember(ctx context.Context, tenantID, userID string) (identity.Taken, error)
	RestoreMember(ctx context.Context, tenantID, userID string) (store.Member, error)
	SuspendMember(ctx context.Context, tenantID, userID string) (store.Member, error)
	SetAddress(ctx context.Context, tenantID, identifierID string) (identity.Place, error)
	SetEnd(ctx context.Context, tenantID, userID string, endsAtMs int64) (store.Member, error)
	TakeBackAddress(ctx context.Context, tenantID, address, requestID string, request proto.Message) (identity.Taken, error)
	ReleaseAccount(ctx context.Context, tenantID, userID, identifierID string, request proto.Message) (member.Released, error)
	ResetAccount(ctx context.Context, p member.ToReset) (member.Reset, error)
	CheckAddresses(ctx context.Context, tenantID string, wanted []member.Wanted) ([]member.Checked, error)
	JoinByDomain(ctx context.Context, tenantID string) (store.Member, error)
	Joinable(ctx context.Context) ([]identity.Tenant, error)
	MatchPhones(ctx context.Context, tenantID string, digests [][]byte) ([]string, error)
	AppointAdmin(ctx context.Context, tenantID, userID, role, reason string) (store.Member, error)
	AddMemberByStaff(ctx context.Context, tenantID, userID, reason string) (store.Member, error)
}

var _ members = (*member.Service)(nil)

// memberCalls serves the calls about places in companies: inviting, accepting, who is in, pausing, leaving, and the
// accounts a company makes.
//
// An error of theirs goes back as it came. It names no token, code, password or address, so nothing somebody typed is
// in an answer or in a log line because a call failed.
type memberCalls struct {
	members members
	words   identity.Looks
	// rows is asked about each row of a call for many people.
	rows rowGate
}

// CreateTenantInvitation invites somebody to a company, or makes an account for them there.
func (c memberCalls) CreateTenantInvitation(ctx context.Context, req *connect.Request[identitypb.CreateTenantInvitationRequest]) (*connect.Response[identitypb.CreateTenantInvitationResponse], error) {
	made, err := c.invite(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return unstored(made), nil
}

// invite does what a CreateTenantInvitation asks, once the gate has let its caller through. A note that could pass for a
// link or an address is refused, as it goes out in a mail of the project's. The code to hand over is in the answer to
// the first call alone, and nowhere else.
func (c memberCalls) invite(ctx context.Context, msg *identitypb.CreateTenantInvitationRequest) (*identitypb.CreateTenantInvitationResponse, error) {
	// The spaces around a note are taken off where it is kept, so they are no reason to refuse one.
	if err := c.words.CheckTyped("note", strings.TrimSpace(msg.GetNote()), noteMost, false); err != nil {
		return nil, err
	}
	endsAtMs, ok := placeEndMs(msg.GetEndsAt())
	if !ok {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationEndInvalid, "The end of the place is not a time that can be set.")
	}
	invited, err := c.members.SendInvitation(ctx, member.ToInvite{
		TenantID:    msg.GetTenantId(),
		Email:       msg.GetEmail(),
		Role:        msg.GetRole(),
		Note:        msg.GetNote(),
		EndsAtMs:    endsAtMs,
		Language:    msg.GetLanguage(),
		ChildID:     msg.GetManagedChildUserId(),
		Username:    msg.GetAccountUsername(),
		Domain:      msg.GetAccountDomain(),
		DisplayName: msg.GetDisplayName(),
		HandOver:    msg.GetHandOver(),
		RequestID:   msg.GetClientRequestId(),
		Request:     msg,
	})
	if err != nil {
		return nil, err
	}
	return &identitypb.CreateTenantInvitationResponse{
		Invitation:      invitationProto(invited.Invitation),
		RawToken:        invited.Token,
		EmailSendStatus: mailStatusProto(invited.Mail),
		SetupCode:       invited.Code,
	}, nil
}

// AcceptTenantInvitation gives the caller the place an invitation offers. There is no token in the answer where the
// company's rule asks for more than the caller has proved.
func (c memberCalls) AcceptTenantInvitation(ctx context.Context, req *connect.Request[identitypb.AcceptTenantInvitationRequest]) (*connect.Response[identitypb.AcceptTenantInvitationResponse], error) {
	accepted, err := c.members.AcceptByToken(ctx, req.Msg.GetToken(), req.Msg.GetProofId())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AcceptTenantInvitationResponse{
		Membership:  memberProto(accepted.Member),
		AccessToken: accepted.Token.AccessToken,
		ExpiresIn:   intToProtoInt32(int(accepted.Token.ExpiresIn)),
	}), nil
}

// GetTenantInvitation says what an invitation is to whoever holds its link, signed in or not. What it says is for one
// mailbox, so nobody on the way keeps it.
func (c memberCalls) GetTenantInvitation(ctx context.Context, req *connect.Request[identitypb.GetTenantInvitationRequest]) (*connect.Response[identitypb.GetTenantInvitationResponse], error) {
	shown, err := c.members.ShowInvitation(ctx, req.Msg.GetToken())
	if err != nil {
		return nil, err
	}
	look, err := c.words.Look(ctx, shown.TenantID)
	if err != nil {
		return nil, err
	}
	return unstored(shownInvitationProto(shown, look)), nil
}

// ListTenantInvitations lists the invitations of a company, the newest first: a page of them where the request has a
// limit, and else all.
func (c memberCalls) ListTenantInvitations(ctx context.Context, req *connect.Request[identitypb.ListTenantInvitationsRequest]) (*connect.Response[identitypb.ListTenantInvitationsResponse], error) {
	invitations, next, err := c.members.ListInvitations(ctx, member.InvitationsAsked{
		TenantID: req.Msg.GetTenantId(),
		Query:    req.Msg.GetQuery(),
		Status:   req.Msg.GetStatus(),
		Limit:    int(req.Msg.GetLimit()),
		Cursor:   req.Msg.GetCursor(),
	})
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantInvitationsResponse{Invitations: make([]*identitypb.TenantInvitation, len(invitations)), NextCursor: next}
	for i, inv := range invitations {
		answer.Invitations[i] = invitationProto(inv)
	}
	return connect.NewResponse(answer), nil
}

// RevokeTenantInvitation ends an open invitation.
func (c memberCalls) RevokeTenantInvitation(ctx context.Context, req *connect.Request[identitypb.RevokeTenantInvitationRequest]) (*connect.Response[identitypb.RevokeTenantInvitationResponse], error) {
	revoked, err := c.members.RevokeInvitation(ctx, req.Msg.GetTenantId(), req.Msg.GetInvitationId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeTenantInvitationResponse{Invitation: invitationProto(revoked)}), nil
}

// SignUpWithTenantInvitation makes an account by an invitation, or sets up one a company made. The tokens are those of
// the session it opened, and empty where it opened none.
func (c memberCalls) SignUpWithTenantInvitation(ctx context.Context, req *connect.Request[identitypb.SignUpWithTenantInvitationRequest]) (*connect.Response[identitypb.SignUpWithTenantInvitationResponse], error) {
	entered, err := c.members.SignUp(ctx, member.ToSignUp{
		Token:       req.Msg.GetToken(),
		Name:        req.Msg.GetName(),
		Password:    req.Msg.GetPassword(),
		AccountName: req.Msg.GetAccountName(),
		Assured:     req.Header().Get(assurance.HeaderName),
	})
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.SignUpWithTenantInvitationResponse{
		User:         accountProto(&entered.User, ""),
		AccessToken:  entered.Session.AccessToken,
		RefreshToken: entered.Session.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(entered.Session.ExpiresIn)),
	}), nil
}

// AcceptInvitation sets up an account the project invited somebody to. The tokens are those of the session it opened,
// and empty where it opened none.
func (c memberCalls) AcceptInvitation(ctx context.Context, req *connect.Request[identitypb.AcceptInvitationRequest]) (*connect.Response[identitypb.AcceptInvitationResponse], error) {
	entered, err := c.members.AcceptInvitation(ctx, req.Msg.GetInvitationToken(), req.Msg.GetPassword(), req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.AcceptInvitationResponse{
		User:         accountProto(&entered.User, ""),
		AccessToken:  entered.Session.AccessToken,
		RefreshToken: entered.Session.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(entered.Session.ExpiresIn)),
	}), nil
}

// InviteUser invites somebody to the project. The answer has the account and no link, token or password: an admin gets
// no way into somebody else's account.
func (c memberCalls) InviteUser(ctx context.Context, req *connect.Request[identitypb.InviteUserRequest]) (*connect.Response[identitypb.InviteUserResponse], error) {
	welcomed, err := c.members.InviteUser(ctx, member.ToWelcome{
		Email:         req.Msg.GetEmail(),
		Name:          req.Msg.GetName(),
		Role:          req.Msg.GetRole(),
		RecoveryEmail: req.Msg.GetRecoveryEmail(),
		QuotaBytes:    req.Msg.GetQuotaBytes(),
		Handed:        req.Msg.GetCreateImmediately(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.InviteUserResponse{User: accountProto(&welcomed.User, "")}), nil
}

// InviteProjectUser invites somebody to a project from the console. The project is the one the gate found the caller
// may invite to, so it is not read here.
func (c memberCalls) InviteProjectUser(ctx context.Context, req *connect.Request[identitypb.InviteProjectUserRequest]) (*connect.Response[identitypb.InviteProjectUserResponse], error) {
	welcomed, err := c.members.InviteProjectUser(ctx, member.ToWelcome{
		Email: req.Msg.GetEmail(),
		Name:  req.Msg.GetName(),
		Role:  req.Msg.GetRole(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.InviteProjectUserResponse{
		User:      invitedUserProto(welcomed.User, req.Msg.GetEmail()),
		EmailSent: welcomed.Mail == member.MailSent,
	}), nil
}

// ListTenantMembers lists who has a place in a company, whatever its state: a page of them where the request has a
// limit, and else all. When somebody last came in is in this list alone, as only an admin gets it.
func (c memberCalls) ListTenantMembers(ctx context.Context, req *connect.Request[identitypb.ListTenantMembersRequest]) (*connect.Response[identitypb.ListTenantMembersResponse], error) {
	places, next, err := c.members.ListMembers(ctx, member.MembersAsked{
		TenantID: req.Msg.GetTenantId(),
		Query:    req.Msg.GetQuery(),
		Role:     req.Msg.GetRole(),
		Status:   req.Msg.GetStatus(),
		Limit:    int(req.Msg.GetLimit()),
		Cursor:   req.Msg.GetCursor(),
	})
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListTenantMembersResponse{Members: make([]*identitypb.TenantMembership, len(places)), NextCursor: next}
	for i, place := range places {
		answer.Members[i] = memberProto(place.Member)
		answer.Members[i].LastEnteredAt = msToTimestamp(place.LastInAtMs)
	}
	return connect.NewResponse(answer), nil
}

// RemoveTenantMember ends somebody's place and takes back what was the company's. For the caller's own account it is
// leaving. Of what was taken back only the addresses and the sessions are counted in the answer: the rest would tell
// that the person is in other companies too.
func (c memberCalls) RemoveTenantMember(ctx context.Context, req *connect.Request[identitypb.RemoveTenantMemberRequest]) (*connect.Response[identitypb.RemoveTenantMemberResponse], error) {
	taken, err := c.members.RemoveMember(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveTenantMemberResponse{
		AddressesTakenBack: intToProtoInt32(taken.Addresses),
		SessionsEnded:      intToProtoInt32(taken.SessionsEnded),
	}), nil
}

// RestoreTenantMember opens a place that was suspended or paused.
func (c memberCalls) RestoreTenantMember(ctx context.Context, req *connect.Request[identitypb.RestoreTenantMemberRequest]) (*connect.Response[identitypb.RestoreTenantMemberResponse], error) {
	restored, err := c.members.RestoreMember(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RestoreTenantMemberResponse{Membership: memberProto(restored)}), nil
}

// SuspendTenantMember stops somebody's place until an admin lifts it.
func (c memberCalls) SuspendTenantMember(ctx context.Context, req *connect.Request[identitypb.SuspendTenantMemberRequest]) (*connect.Response[identitypb.SuspendTenantMemberResponse], error) {
	suspended, err := c.members.SuspendMember(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SuspendTenantMemberResponse{Membership: memberProto(suspended)}), nil
}

// SetMembershipAddress makes the caller's place hang on another of their addresses, or asks to. The place reads as in
// ListMyTenants.
func (c memberCalls) SetMembershipAddress(ctx context.Context, req *connect.Request[identitypb.SetMembershipAddressRequest]) (*connect.Response[identitypb.SetMembershipAddressResponse], error) {
	place, err := c.members.SetAddress(ctx, req.Msg.GetTenantId(), req.Msg.GetIdentifierId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetMembershipAddressResponse{Tenant: placeProto(place)}), nil
}

// SetMembershipEnd sets when somebody's place ends by itself, or that it does not.
func (c memberCalls) SetMembershipEnd(ctx context.Context, req *connect.Request[identitypb.SetMembershipEndRequest]) (*connect.Response[identitypb.SetMembershipEndResponse], error) {
	endsAtMs, ok := placeEndMs(req.Msg.GetEndsAt())
	if !ok {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.PlaceEndInvalid, "The end of the place is not a time that can be set.")
	}
	changed, err := c.members.SetEnd(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), endsAtMs)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetMembershipEndResponse{Membership: memberProto(changed)}), nil
}

// TakeBackAddress frees an address on one of the company's domains, whoever holds it. That somebody held it is told by
// the counts only.
func (c memberCalls) TakeBackAddress(ctx context.Context, req *connect.Request[identitypb.TakeBackAddressRequest]) (*connect.Response[identitypb.TakeBackAddressResponse], error) {
	taken, err := c.members.TakeBackAddress(ctx, req.Msg.GetTenantId(), req.Msg.GetAddress(), req.Msg.GetClientRequestId(), req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.TakeBackAddressResponse{
		SessionsEnded:      intToProtoInt32(taken.SessionsEnded),
		InvitationsRevoked: intToProtoInt32(taken.InvitationsRevoked),
		AppPasswordsEnded:  intToProtoInt32(taken.AppPasswordsEnded),
	}), nil
}

// ReleaseAccount lets go an account that only the company's ways open.
func (c memberCalls) ReleaseAccount(ctx context.Context, req *connect.Request[identitypb.ReleaseAccountRequest]) (*connect.Response[identitypb.ReleaseAccountResponse], error) {
	released, err := c.members.ReleaseAccount(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetIdentifierId(), req.Msg)
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ReleaseAccountResponse{SessionsEnded: intToProtoInt32(released.SessionsEnded)}
	if released.Member != nil {
		answer.Membership = memberProto(*released.Member)
	}
	return connect.NewResponse(answer), nil
}

// ResetManagedAccount starts an account the company made again. The code is in the answer only where the admin hands it
// over, and there alone.
func (c memberCalls) ResetManagedAccount(ctx context.Context, req *connect.Request[identitypb.ResetManagedAccountRequest]) (*connect.Response[identitypb.ResetManagedAccountResponse], error) {
	reset, err := c.members.ResetAccount(ctx, member.ToReset{
		TenantID: req.Msg.GetTenantId(),
		UserID:   req.Msg.GetUserId(),
		Delivery: req.Msg.GetDeliveryAddress(),
		HandOver: req.Msg.GetHandOver(),
	})
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.ResetManagedAccountResponse{
		Invitation:      invitationProto(reset.Invitation),
		EmailSendStatus: mailStatusProto(reset.Mail),
		SetupCode:       reset.Code,
	}), nil
}

// CheckManagedAddresses says which names on a company's domains it could make accounts at, in the order it asked. Each
// has the address as the account would have it, and none where the name makes no address.
func (c memberCalls) CheckManagedAddresses(ctx context.Context, req *connect.Request[identitypb.CheckManagedAddressesRequest]) (*connect.Response[identitypb.CheckManagedAddressesResponse], error) {
	wanted := make([]member.Wanted, len(req.Msg.GetAddresses()))
	for i, address := range req.Msg.GetAddresses() {
		wanted[i] = member.Wanted{Username: address.GetUsername(), Domain: address.GetDomain()}
	}
	checked, err := c.members.CheckAddresses(ctx, req.Msg.GetTenantId(), wanted)
	if err != nil {
		return nil, err
	}
	answer := &identitypb.CheckManagedAddressesResponse{Results: make([]*identitypb.ManagedAddressCheck, len(checked))}
	for i, name := range checked {
		answer.Results[i] = &identitypb.ManagedAddressCheck{Status: nameStatusProto(name.Status)}
		if username, domain, ok := strings.Cut(name.Address, "@"); ok {
			answer.Results[i].Address = &identitypb.ManagedAddress{Username: username, Domain: domain}
		}
	}
	return connect.NewResponse(answer), nil
}

// JoinTenantByDomain gives the caller a place in the company of one of their addresses.
func (c memberCalls) JoinTenantByDomain(ctx context.Context, req *connect.Request[identitypb.JoinTenantByDomainRequest]) (*connect.Response[identitypb.JoinTenantByDomainResponse], error) {
	if strings.TrimSpace(req.Msg.GetTenantId()) == "" {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.DomainJoinNotOffered, "Name the organization to join.")
	}
	joined, err := c.members.JoinByDomain(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.JoinTenantByDomainResponse{Membership: memberProto(joined)}), nil
}

// ListJoinableTenants lists the companies the caller could join by an address of theirs: what each is called, and
// neither who is in it nor how many.
func (c memberCalls) ListJoinableTenants(ctx context.Context, _ *connect.Request[identitypb.ListJoinableTenantsRequest]) (*connect.Response[identitypb.ListJoinableTenantsResponse], error) {
	companies, err := c.members.Joinable(ctx)
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListJoinableTenantsResponse{Tenants: make([]*identitypb.JoinableTenant, len(companies))}
	for i, company := range companies {
		answer.Tenants[i] = &identitypb.JoinableTenant{TenantId: company.ID, Name: company.Name}
	}
	return connect.NewResponse(answer), nil
}

// MatchTenantMemberPhones returns the members whose number is among those a service asks about.
func (c memberCalls) MatchTenantMemberPhones(ctx context.Context, req *connect.Request[identitypb.MatchTenantMemberPhonesRequest]) (*connect.Response[identitypb.MatchTenantMemberPhonesResponse], error) {
	matched, err := c.members.MatchPhones(ctx, req.Msg.GetTenantId(), req.Msg.GetPhoneNumberHashes())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.MatchTenantMemberPhonesResponse{UserIds: matched}), nil
}

// AdminAddTenantAdmin gives a company that nobody can govern an owner or an admin. The project is the one the gate
// found the caller works for, so it is not read here.
func (c memberCalls) AdminAddTenantAdmin(ctx context.Context, req *connect.Request[identitypb.AdminAddTenantAdminRequest]) (*connect.Response[identitypb.AdminAddTenantAdminResponse], error) {
	appointed, err := c.members.AppointAdmin(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetRole(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminAddTenantAdminResponse{Membership: memberProto(appointed)}), nil
}

// AdminAddTenantMember gives somebody a place as a member on the word of the product's staff. The project is the one
// the gate found the caller works for, so it is not read here.
func (c memberCalls) AdminAddTenantMember(ctx context.Context, req *connect.Request[identitypb.AdminAddTenantMemberRequest]) (*connect.Response[identitypb.AdminAddTenantMemberResponse], error) {
	added, err := c.members.AddMemberByStaff(ctx, req.Msg.GetTenantId(), req.Msg.GetUserId(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AdminAddTenantMemberResponse{Membership: memberProto(added)}), nil
}

// placeEndMs returns when a place is to end, in milliseconds, and 0 where no end was named. ok is false for a moment
// that would read as none, or that is no time of the calendar.
func placeEndMs(at *timestamppb.Timestamp) (endsAtMs int64, ok bool) {
	if at == nil {
		return 0, true
	}
	endsAtMs = at.AsTime().UnixMilli()
	return endsAtMs, at.IsValid() && endsAtMs > 0
}
