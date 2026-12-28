package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
)

// familyCalls serves the calls about children's accounts and their guardians, about consent, a date of birth that is
// missing, and identity checks.
type familyCalls struct {
	family *family.Service
}

// CreateManagedChildAccount makes a child's account for a parent.
func (c familyCalls) CreateManagedChildAccount(ctx context.Context, req *connect.Request[identitypb.CreateManagedChildAccountRequest]) (*connect.Response[identitypb.CreateManagedChildAccountResponse], error) {
	child, err := newChildOf(req.Msg)
	if err != nil {
		return nil, err
	}
	made, err := c.family.CreateChild(ctx, req.Msg.GetClientRequestId(), req.Msg, child)
	if err != nil {
		return nil, err
	}
	// The ticket puts a passkey on the account, which then opens it.
	return unstored(&identitypb.CreateManagedChildAccountResponse{
		Child:          accountProto(&made.Child, ""),
		Consent:        consentProto(made.Consent),
		EnrolmentToken: made.EnrolmentTicket,
	}), nil
}

// GetManagedChildProfile returns a child's account to its guardian.
func (c familyCalls) GetManagedChildProfile(ctx context.Context, req *connect.Request[identitypb.GetManagedChildProfileRequest]) (*connect.Response[identitypb.GetManagedChildProfileResponse], error) {
	child, err := c.family.Child(ctx, req.Msg.GetChildUserId(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetManagedChildProfileResponse{Child: accountProto(&child, "")}), nil
}

// SetManagedChildPassword gives a child a new password. It is passed on as typed, as a space at its end is part of it.
func (c familyCalls) SetManagedChildPassword(ctx context.Context, req *connect.Request[identitypb.SetManagedChildPasswordRequest]) (*connect.Response[identitypb.SetManagedChildPasswordResponse], error) {
	if err := c.family.SetPassword(ctx, req.Msg.GetChildUserId(), req.Msg.GetNewPassword(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetManagedChildPasswordResponse{}), nil
}

// SetManagedChildUsername gives a child another name to sign in with.
func (c familyCalls) SetManagedChildUsername(ctx context.Context, req *connect.Request[identitypb.SetManagedChildUsernameRequest]) (*connect.Response[identitypb.SetManagedChildUsernameResponse], error) {
	child, err := c.family.SetUsername(ctx, req.Msg.GetChildUserId(), req.Msg.GetUsername(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetManagedChildUsernameResponse{Child: accountProto(&child, "")}), nil
}

// RevokeManagedChildSessions signs a child out everywhere.
func (c familyCalls) RevokeManagedChildSessions(ctx context.Context, req *connect.Request[identitypb.RevokeManagedChildSessionsRequest]) (*connect.Response[identitypb.RevokeManagedChildSessionsResponse], error) {
	if err := c.family.RevokeSessions(ctx, req.Msg.GetChildUserId(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeManagedChildSessionsResponse{}), nil
}

// DeactivateManagedChildAccount switches a child's account off.
func (c familyCalls) DeactivateManagedChildAccount(ctx context.Context, req *connect.Request[identitypb.DeactivateManagedChildAccountRequest]) (*connect.Response[identitypb.DeactivateManagedChildAccountResponse], error) {
	if err := c.family.Deactivate(ctx, req.Msg.GetChildUserId(), req.Msg.GetReason(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeactivateManagedChildAccountResponse{}), nil
}

// ReactivateManagedChildAccount switches a child's account on again.
func (c familyCalls) ReactivateManagedChildAccount(ctx context.Context, req *connect.Request[identitypb.ReactivateManagedChildAccountRequest]) (*connect.Response[identitypb.ReactivateManagedChildAccountResponse], error) {
	if err := c.family.Reactivate(ctx, req.Msg.GetChildUserId(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReactivateManagedChildAccountResponse{}), nil
}

// DeleteManagedChildAccount erases a child's account. It answers the same when it is sent again.
func (c familyCalls) DeleteManagedChildAccount(ctx context.Context, req *connect.Request[identitypb.DeleteManagedChildAccountRequest]) (*connect.Response[identitypb.DeleteManagedChildAccountResponse], error) {
	if err := c.family.DeleteChild(ctx, req.Msg.GetChildUserId(), stepUpOf(req.Msg)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteManagedChildAccountResponse{}), nil
}

// ListManagedChildren lists the caller's children.
func (c familyCalls) ListManagedChildren(ctx context.Context, req *connect.Request[identitypb.ListManagedChildrenRequest]) (*connect.Response[identitypb.ListManagedChildrenResponse], error) {
	children, next, err := c.family.ListChildren(ctx, req.Msg.GetLimit(), req.Msg.GetCursor())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListManagedChildrenResponse{Children: familyProto(children), NextCursor: next}), nil
}

// GetGuardians lists a child's guardians, and who was asked to be one.
func (c familyCalls) GetGuardians(ctx context.Context, req *connect.Request[identitypb.GetGuardiansRequest]) (*connect.Response[identitypb.GetGuardiansResponse], error) {
	guardians, next, err := c.family.ListGuardians(ctx, req.Msg.GetChildUserId(), req.Msg.GetLimit(), req.Msg.GetCursor())
	if err != nil {
		return nil, err
	}
	resp := &identitypb.GetGuardiansResponse{Guardians: familyProto(guardians), NextCursor: next}
	// A child has a few invitations at most, so the first page has them all.
	if req.Msg.GetCursor() == "" {
		if resp.Invitations, err = c.openGuardianInvitations(ctx, req.Msg.GetChildUserId()); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

// GetManagedChildAuthorization tells another service of the project whether somebody may decide for a child.
func (c familyCalls) GetManagedChildAuthorization(ctx context.Context, req *connect.Request[identitypb.GetManagedChildAuthorizationRequest]) (*connect.Response[identitypb.GetManagedChildAuthorizationResponse], error) {
	authorized, err := c.family.Authorized(ctx, req.Msg.GetChildUserId(), req.Msg.GetGuardianUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetManagedChildAuthorizationResponse{Authorized: authorized}), nil
}

// GrantParentalConsent gives the caller's consent for a child who waits for it.
func (c familyCalls) GrantParentalConsent(ctx context.Context, req *connect.Request[identitypb.GrantParentalConsentRequest]) (*connect.Response[identitypb.GrantParentalConsentResponse], error) {
	given, err := c.family.Grant(ctx, req.Msg.GetChildUserId(), req.Msg.GetPolicyVersion(), stepUpOf(req.Msg))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GrantParentalConsentResponse{
		Record: consentProto(given.Consent), ChildStatus: userStatusToProto(given.ChildStatus),
	}), nil
}

// RevokeParentalConsent takes the caller's consent for a child back. The answer has the status the account is left in,
// which another guardian's consent may keep as it was.
func (c familyCalls) RevokeParentalConsent(ctx context.Context, req *connect.Request[identitypb.RevokeParentalConsentRequest]) (*connect.Response[identitypb.RevokeParentalConsentResponse], error) {
	taken, err := c.family.Revoke(ctx, req.Msg.GetChildUserId(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeParentalConsentResponse{
		Record: consentProto(taken.Consent), ChildStatus: userStatusToProto(taken.ChildStatus),
	}), nil
}

// SubmitDateOfBirth takes a date of birth that a sign-in asked for, and signs in. A child who waits for consent gets
// their account and no token.
func (c familyCalls) SubmitDateOfBirth(ctx context.Context, req *connect.Request[identitypb.SubmitDateOfBirthRequest]) (*connect.Response[identitypb.SubmitDateOfBirthResponse], error) {
	date, err := dateOfBirthInput(req.Msg.GetDateOfBirthMs(), req.Msg.DateOfBirthUnixMs)
	if err != nil {
		return nil, err
	}
	born, err := c.family.SubmitDateOfBirth(ctx, req.Msg.GetCompletionToken(), date)
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.SubmitDateOfBirthResponse{
		User:         accountProto(&born.User, ""),
		AccessToken:  born.Session.AccessToken,
		RefreshToken: born.Session.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(born.Session.ExpiresIn)),
	}), nil
}

// BeginIdentityVerification begins a check of the caller's identity.
func (c familyCalls) BeginIdentityVerification(ctx context.Context, _ *connect.Request[identitypb.BeginIdentityVerificationRequest]) (*connect.Response[identitypb.BeginIdentityVerificationResponse], error) {
	begun, err := c.family.BeginCheck(ctx)
	if err != nil {
		return nil, err
	}
	// The token opens a session at the provider.
	return unstored(&identitypb.BeginIdentityVerificationResponse{
		VerificationId: begun.ID,
		Provider:       begun.Provider,
		SessionToken:   begun.SessionToken,
		ExpiresAt:      msToTimestamp(begun.ExpiresAtMs),
	}), nil
}

// GetIdentityVerificationStatus tells the caller how their identity check stands.
func (c familyCalls) GetIdentityVerificationStatus(ctx context.Context, req *connect.Request[identitypb.GetIdentityVerificationStatusRequest]) (*connect.Response[identitypb.GetIdentityVerificationStatusResponse], error) {
	check, err := c.family.CheckStatus(ctx, req.Msg.GetVerificationId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetIdentityVerificationStatusResponse{Verification: identityCheckProto(check)}), nil
}

// familyProto are the accounts of a page of children or guardians, in its order.
func familyProto(accounts []identity.User) []*identitypb.User {
	page := make([]*identitypb.User, len(accounts))
	for i := range accounts {
		page[i] = accountProto(&accounts[i], "")
	}
	return page
}
