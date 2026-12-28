package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/pkg/assurance"
)

// ChangePassword sets the caller's own password.
func (c accountCalls) ChangePassword(ctx context.Context, req *connect.Request[identitypb.ChangePasswordRequest]) (*connect.Response[identitypb.ChangePasswordResponse], error) {
	if err := c.accounts.ChangePassword(ctx, req.Msg.GetCurrentPassword(), req.Msg.GetNewPassword()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ChangePasswordResponse{}), nil
}

// CompleteRequiredPasswordChange sets the password somebody has to change before they may sign in, and signs them in.
func (c accountCalls) CompleteRequiredPasswordChange(ctx context.Context, req *connect.Request[identitypb.CompleteRequiredPasswordChangeRequest]) (*connect.Response[identitypb.CompleteRequiredPasswordChangeResponse], error) {
	in, err := c.accounts.CompleteRequiredPasswordChange(ctx, req.Msg.GetCompletionToken(), req.Msg.GetNewPassword(), req.Msg.GetSecondFactorCode())
	if err != nil {
		return nil, err
	}
	u, err := c.sessions.User(ctx, in.SID)
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.CompleteRequiredPasswordChangeResponse{
		User:         accountProto(u, ""), // The answer of a sign-in leaves the language out. GetCurrentUser has it.
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// RequestPasswordReset mails the link that sets a password. The answer is the same whoever has the address, and so is
// the refusal of a call from an app that did not show it is a genuine one: it comes before the address is read.
func (c accountCalls) RequestPasswordReset(ctx context.Context, req *connect.Request[identitypb.RequestPasswordResetRequest]) (*connect.Response[identitypb.RequestPasswordResetResponse], error) {
	if err := c.assurance.Assured(ctx, "password_reset", req.Header().Get(assurance.HeaderName)); err != nil {
		return nil, err
	}
	askAdmin, err := c.accounts.RequestPasswordReset(ctx, account.Reset{Email: req.Msg.GetEmail(), ReturnTo: req.Msg.GetReturnTo()})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestPasswordResetResponse{AskAdmin: askAdmin}), nil
}

// ConfirmPasswordReset sets a password with the link that was mailed. It signs nobody in.
func (c accountCalls) ConfirmPasswordReset(ctx context.Context, req *connect.Request[identitypb.ConfirmPasswordResetRequest]) (*connect.Response[identitypb.ConfirmPasswordResetResponse], error) {
	if err := c.accounts.ConfirmPasswordReset(ctx, req.Msg.GetToken(), req.Msg.GetNewPassword()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ConfirmPasswordResetResponse{}), nil
}

// ResetUserPassword has somebody mailed the link that sets a password, for an admin of the project. The answer has a
// field for a password and one for a token, and both are always empty: the link goes to the person alone.
func (c accountCalls) ResetUserPassword(ctx context.Context, req *connect.Request[identitypb.ResetUserPasswordRequest]) (*connect.Response[identitypb.ResetUserPasswordResponse], error) {
	if err := c.accounts.ResetUserPassword(ctx, req.Msg.GetUserId(), req.Msg.GetGenerateTempPassword()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ResetUserPasswordResponse{}), nil
}

// SendProjectUserPasswordReset is the same for the owner of a project, from the console.
func (c accountCalls) SendProjectUserPasswordReset(ctx context.Context, req *connect.Request[identitypb.SendProjectUserPasswordResetRequest]) (*connect.Response[identitypb.SendProjectUserPasswordResetResponse], error) {
	if err := c.accounts.SendProjectUserPasswordReset(ctx, req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SendProjectUserPasswordResetResponse{}), nil
}
