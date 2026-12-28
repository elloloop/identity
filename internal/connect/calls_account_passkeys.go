package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// BeginPasskeyRegistration makes the options a device makes a passkey with.
func (c accountCalls) BeginPasskeyRegistration(ctx context.Context, req *connect.Request[identitypb.BeginPasskeyRegistrationRequest]) (*connect.Response[identitypb.BeginPasskeyRegistrationResponse], error) {
	options, challengeID, err := c.accounts.BeginPasskey(ctx, req.Msg.GetEnrolmentToken())
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.BeginPasskeyRegistrationResponse{OptionsJson: options, ChallengeId: challengeID})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// CompletePasskeyRegistration keeps a new passkey, and signs in whoever made it with a ticket.
func (c accountCalls) CompletePasskeyRegistration(ctx context.Context, req *connect.Request[identitypb.CompletePasskeyRegistrationRequest]) (*connect.Response[identitypb.CompletePasskeyRegistrationResponse], error) {
	added, err := c.accounts.CompletePasskey(ctx, req.Msg.GetChallengeId(), req.Msg.GetCredentialJson(), req.Msg.GetDeviceName(), req.Msg.GetEnrolmentToken())
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.CompletePasskeyRegistrationResponse{Credential: passkeyInfoProto(added.Passkey)})
	if in := added.SignedIn; in != nil {
		answer.Msg.AccessToken = in.AccessToken
		answer.Msg.RefreshToken = in.RefreshToken
		answer.Msg.ExpiresIn = intToProtoInt32(int(in.ExpiresIn))
		answer.Header().Set("Cache-Control", "no-store")
	}
	return answer, nil
}

// BeginPasskeyEligibilityVerification asks for one passkey, so that it may approve things from then on.
func (c accountCalls) BeginPasskeyEligibilityVerification(ctx context.Context, req *connect.Request[identitypb.BeginPasskeyEligibilityVerificationRequest]) (*connect.Response[identitypb.BeginPasskeyEligibilityVerificationResponse], error) {
	options, challengeID, err := c.accounts.BeginApproving(ctx, req.Msg.GetCredentialId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.BeginPasskeyEligibilityVerificationResponse{OptionsJson: options, ChallengeId: challengeID}), nil
}

// CompletePasskeyEligibilityVerification lets a passkey approve things.
func (c accountCalls) CompletePasskeyEligibilityVerification(ctx context.Context, req *connect.Request[identitypb.CompletePasskeyEligibilityVerificationRequest]) (*connect.Response[identitypb.CompletePasskeyEligibilityVerificationResponse], error) {
	approves, err := c.accounts.CompleteApproving(ctx, req.Msg.GetCredentialId(), req.Msg.GetChallengeId(), req.Msg.GetCredentialJson())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CompletePasskeyEligibilityVerificationResponse{Credential: passkeyInfoProto(approves)}), nil
}

// ListPasskeys lists the caller's passkeys.
func (c accountCalls) ListPasskeys(ctx context.Context, _ *connect.Request[identitypb.ListPasskeysRequest]) (*connect.Response[identitypb.ListPasskeysResponse], error) {
	have, err := c.accounts.Passkeys(ctx)
	if err != nil {
		return nil, err
	}
	credentials := make([]*identitypb.PasskeyCredentialInfo, len(have))
	for i, p := range have {
		credentials[i] = passkeyInfoProto(p)
	}
	return connect.NewResponse(&identitypb.ListPasskeysResponse{Credentials: credentials}), nil
}

// DeletePasskey takes a passkey off the caller's account.
func (c accountCalls) DeletePasskey(ctx context.Context, req *connect.Request[identitypb.DeletePasskeyRequest]) (*connect.Response[identitypb.DeletePasskeyResponse], error) {
	if err := c.accounts.DeletePasskey(ctx, req.Msg.GetCredentialId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeletePasskeyResponse{}), nil
}
