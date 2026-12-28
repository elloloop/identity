package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// BeginTotpSetup makes a secret for an authenticator, and recovery codes. They are in this one answer and never shown
// again, so nothing between here and the app may keep it.
func (c accountCalls) BeginTotpSetup(ctx context.Context, _ *connect.Request[identitypb.BeginTotpSetupRequest]) (*connect.Response[identitypb.BeginTotpSetupResponse], error) {
	begun, err := c.accounts.BeginAuthenticator(ctx)
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.BeginTotpSetupResponse{
		Secret: begun.Secret, QrCodeUri: begun.QRURI, RecoveryCodes: begun.RecoveryCodes,
	})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}

// VerifyTotpSetup turns the authenticator on with a code of it. verified is always true: a code that is not right is an
// error.
func (c accountCalls) VerifyTotpSetup(ctx context.Context, req *connect.Request[identitypb.VerifyTotpSetupRequest]) (*connect.Response[identitypb.VerifyTotpSetupResponse], error) {
	if err := c.accounts.FinishAuthenticator(ctx, req.Msg.GetCode()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyTotpSetupResponse{Verified: true}), nil
}

// DisableTotp turns the authenticator off.
func (c accountCalls) DisableTotp(ctx context.Context, req *connect.Request[identitypb.DisableTotpRequest]) (*connect.Response[identitypb.DisableTotpResponse], error) {
	if err := c.accounts.StopAuthenticator(ctx, req.Msg.GetPassword()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DisableTotpResponse{}), nil
}

// RegenerateRecoveryCodes makes ten new recovery codes. Those of before are worth nothing then.
func (c accountCalls) RegenerateRecoveryCodes(ctx context.Context, req *connect.Request[identitypb.RegenerateRecoveryCodesRequest]) (*connect.Response[identitypb.RegenerateRecoveryCodesResponse], error) {
	codes, err := c.accounts.NewRecoveryCodes(ctx, req.Msg.GetPassword())
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.RegenerateRecoveryCodesResponse{RecoveryCodes: codes})
	answer.Header().Set("Cache-Control", "no-store")
	return answer, nil
}
