package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// InviteGuardian asks another adult by mail to look after a child too.
func (c familyCalls) InviteGuardian(ctx context.Context, req *connect.Request[identitypb.InviteGuardianRequest]) (*connect.Response[identitypb.InviteGuardianResponse], error) {
	invited, err := c.family.InviteGuardian(ctx, req.Msg.GetChildUserId(), req.Msg.GetEmail(), req.Msg.GetLanguage(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	mail := identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED
	if invited.Sent {
		mail = identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT
	}
	return connect.NewResponse(&identitypb.InviteGuardianResponse{
		Invitation: guardianInvitationProto(invited.Invitation), EmailSendStatus: mail,
	}), nil
}

// CancelGuardianInvitation takes back an invitation for a child.
func (c familyCalls) CancelGuardianInvitation(ctx context.Context, req *connect.Request[identitypb.CancelGuardianInvitationRequest]) (*connect.Response[identitypb.CancelGuardianInvitationResponse], error) {
	if err := c.family.CancelInvitation(ctx, req.Msg.GetChildUserId(), req.Msg.GetInvitationId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CancelGuardianInvitationResponse{}), nil
}

// GetGuardianInvitation tells somebody who was invited who asks them, and for which child.
func (c familyCalls) GetGuardianInvitation(ctx context.Context, req *connect.Request[identitypb.GetGuardianInvitationRequest]) (*connect.Response[identitypb.GetGuardianInvitationResponse], error) {
	asked, err := c.family.Invitation(ctx, req.Msg.GetToken())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetGuardianInvitationResponse{
		ChildDisplayName:     asked.Child,
		InvitedByDisplayName: asked.InvitedBy,
		ExpiresAt:            msToTimestamp(asked.ExpiresAtMs),
	}), nil
}

// AcceptGuardianInvitation makes the caller a guardian of the child they were asked to look after.
func (c familyCalls) AcceptGuardianInvitation(ctx context.Context, req *connect.Request[identitypb.AcceptGuardianInvitationRequest]) (*connect.Response[identitypb.AcceptGuardianInvitationResponse], error) {
	guarding, err := c.family.AcceptInvitation(ctx, req.Msg.GetToken(), req.Msg.GetPolicyVersion(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AcceptGuardianInvitationResponse{
		Record: consentProto(guarding.Consent), Child: accountProto(&guarding.Child, ""),
	}), nil
}

// RemoveGuardian ends somebody's care of a child.
func (c familyCalls) RemoveGuardian(ctx context.Context, req *connect.Request[identitypb.RemoveGuardianRequest]) (*connect.Response[identitypb.RemoveGuardianResponse], error) {
	if err := c.family.RemoveGuardian(ctx, req.Msg.GetChildUserId(), req.Msg.GetGuardianUserId(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveGuardianResponse{}), nil
}

// ResetManagedChildPasskeys takes every passkey of a child away, and answers with a ticket for a new one.
func (c familyCalls) ResetManagedChildPasskeys(ctx context.Context, req *connect.Request[identitypb.ResetManagedChildPasskeysRequest]) (*connect.Response[identitypb.ResetManagedChildPasskeysResponse], error) {
	ticket, removed, err := c.family.ResetPasskeys(ctx, req.Msg.GetChildUserId(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	// The ticket puts a passkey on the account, which then opens it.
	return unstored(&identitypb.ResetManagedChildPasskeysResponse{
		EnrolmentToken: ticket, PasskeysRemoved: intToProtoInt32(removed),
	}), nil
}

// openGuardianInvitations are the invitations for a child that nobody answered yet, as the contract has them.
func (c familyCalls) openGuardianInvitations(ctx context.Context, childID string) ([]*identitypb.GuardianInvitation, error) {
	open, err := c.family.OpenInvitations(ctx, childID)
	if err != nil {
		return nil, err
	}
	shown := make([]*identitypb.GuardianInvitation, len(open))
	for i, invitation := range open {
		shown[i] = guardianInvitationProto(invitation)
	}
	return shown, nil
}

// guardianInvitationProto is an invitation as the child's guardians read it.
func guardianInvitationProto(i identity.GuardianInvitation) *identitypb.GuardianInvitation {
	return &identitypb.GuardianInvitation{
		Id:              i.ID,
		ChildUserId:     i.ChildUserID,
		Email:           i.Email,
		InvitedByUserId: i.InvitedByUserID,
		CreatedAt:       msToTimestamp(i.CreatedAtMs),
		ExpiresAt:       msToTimestamp(i.ExpiresAtMs),
	}
}
