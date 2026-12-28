package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/pkg/assurance"
)

// olderCalls serves the calls of apps that do not speak of proofs. Each runs as the newer call that identity.Asks names
// for it, asks what it asked before, and answers in the words its apps know. None of them decides anything here.
//
// What comes in is a secret more often than not, so nothing of a request is logged here or put in an error, and nothing
// on the way may keep an answer that holds a token or names a proof.
type olderCalls struct {
	older *older.Service
}

// PasswordLogin signs in with an address or a username, and a password. Where a second step is needed the answer names
// it, and has no user and no token. id_token is always empty. A newer app calls FinishProof.
func (c olderCalls) PasswordLogin(ctx context.Context, req *connect.Request[identitypb.PasswordLoginRequest]) (*connect.Response[identitypb.PasswordLoginResponse], error) {
	signed, err := c.older.PasswordLogin(ctx,
		req.Msg.GetEmail(), req.Msg.GetPassword(), req.Header().Get(assurance.HeaderName))
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.PasswordLoginResponse{
		User:             in.User,
		AccessToken:      in.AccessToken,
		RefreshToken:     in.RefreshToken,
		ExpiresIn:        in.ExpiresIn,
		TotpRequired:     in.SecondStep,
		LoginChallengeId: in.SecondStepFor,
	}), nil
}

// BeginOAuthLogin gives the address of a provider's sign-in page. state_token is the proof that OAuthLogin and
// LinkIdentity finish. code_verifier is empty, as this service keeps it. tenant is not read: which directories of a
// provider may sign in is the project's to set. A newer app calls StartProof.
func (c olderCalls) BeginOAuthLogin(ctx context.Context, req *connect.Request[identitypb.BeginOAuthLoginRequest]) (*connect.Response[identitypb.BeginOAuthLoginResponse], error) {
	leaving, err := c.older.BeginProvider(ctx, req.Msg.GetProvider(), req.Msg.GetRedirectUri())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.BeginOAuthLoginResponse{
		AuthorizationUrl: leaving.URL,
		State:            leaving.State,
		StateToken:       leaving.ProofID,
		ExpiresIn:        intToProtoInt32(int(leaving.ExpiresIn)),
	}), nil
}

// OAuthLogin signs in with what a provider sent back. code_verifier and tenant are not read, as BeginOAuthLogin says. A
// newer app calls FinishProof.
func (c olderCalls) OAuthLogin(ctx context.Context, req *connect.Request[identitypb.OAuthLoginRequest]) (*connect.Response[identitypb.OAuthLoginResponse], error) {
	signed, err := c.older.Provider(ctx, olderBack(
		req.Msg.GetProvider(), req.Msg.GetRedirectUri(), req.Msg.GetStateToken(), req.Msg.GetState(), req.Msg.GetCode(),
		req.Msg.GetAppleUserPayload()))
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.OAuthLoginResponse{
		User: in.User, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, ExpiresIn: in.ExpiresIn,
	}), nil
}

// NativeOAuthLogin signs in with the token a provider's own kit gave a phone app. The gate has read product, and the call
// is in its project. A newer app calls FinishProof.
func (c olderCalls) NativeOAuthLogin(ctx context.Context, req *connect.Request[identitypb.NativeOAuthLoginRequest]) (*connect.Response[identitypb.NativeOAuthLoginResponse], error) {
	signed, err := c.older.Native(ctx,
		req.Msg.GetProvider(), req.Msg.GetIdToken(), req.Msg.GetNonce())
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.NativeOAuthLoginResponse{
		User: in.User, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, ExpiresIn: in.ExpiresIn,
	}), nil
}

// RedeemOAuthCode signs in with the one-time code of the hosted page. A newer app calls FinishProof.
func (c olderCalls) RedeemOAuthCode(ctx context.Context, req *connect.Request[identitypb.RedeemOAuthCodeRequest]) (*connect.Response[identitypb.RedeemOAuthCodeResponse], error) {
	signed, err := c.older.Redeem(ctx, req.Msg.GetCode(), req.Msg.GetCodeVerifier())
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.RedeemOAuthCodeResponse{
		User: in.User, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, ExpiresIn: in.ExpiresIn,
	}), nil
}

// RequestEmailLoginCode mails a code to sign in with, and says the same whoever has the address. A newer app calls
// StartProof.
func (c olderCalls) RequestEmailLoginCode(ctx context.Context, req *connect.Request[identitypb.RequestEmailLoginCodeRequest]) (*connect.Response[identitypb.RequestEmailLoginCodeResponse], error) {
	if err := c.older.SendCode(ctx, req.Msg.GetEmail(), req.Header().Get(assurance.HeaderName)); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestEmailLoginCodeResponse{}), nil
}

// VerifyEmailLoginCode signs in with a mailed code. Where a second step is needed the answer names it, and has no user
// and no token. A newer app calls FinishProof.
func (c olderCalls) VerifyEmailLoginCode(ctx context.Context, req *connect.Request[identitypb.VerifyEmailLoginCodeRequest]) (*connect.Response[identitypb.VerifyEmailLoginCodeResponse], error) {
	signed, err := c.older.Code(ctx, req.Msg.GetEmail(), req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.VerifyEmailLoginCodeResponse{
		User:             in.User,
		AccessToken:      in.AccessToken,
		RefreshToken:     in.RefreshToken,
		ExpiresIn:        in.ExpiresIn,
		TotpRequired:     in.SecondStep,
		LoginChallengeId: in.SecondStepFor,
	}), nil
}

// VerifyTotp finishes a sign-in with the code of its second step. A newer app calls FinishProof.
func (c olderCalls) VerifyTotp(ctx context.Context, req *connect.Request[identitypb.VerifyTotpRequest]) (*connect.Response[identitypb.VerifyTotpResponse], error) {
	signed, err := c.older.SecondStep(ctx, req.Msg.GetLoginChallengeId(), req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.VerifyTotpResponse{
		User: in.User, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, ExpiresIn: in.ExpiresIn,
	}), nil
}

// BeginPasskeyLogin makes what a device needs to sign in with a passkey. A newer app calls StartProof.
func (c olderCalls) BeginPasskeyLogin(ctx context.Context, req *connect.Request[identitypb.BeginPasskeyLoginRequest]) (*connect.Response[identitypb.BeginPasskeyLoginResponse], error) {
	options, id, err := c.older.BeginPasskey(ctx, req.Msg.GetEmail())
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.BeginPasskeyLoginResponse{OptionsJson: options, ChallengeId: id}), nil
}

// CompletePasskeyLogin signs in with a passkey's answer. A newer app calls FinishProof.
func (c olderCalls) CompletePasskeyLogin(ctx context.Context, req *connect.Request[identitypb.CompletePasskeyLoginRequest]) (*connect.Response[identitypb.CompletePasskeyLoginResponse], error) {
	signed, err := c.older.Passkey(ctx, req.Msg.GetChallengeId(), req.Msg.GetCredentialJson())
	if err != nil {
		return nil, err
	}
	in := olderSessionOf(signed)
	return unstored(&identitypb.CompletePasskeyLoginResponse{
		User: in.User, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, ExpiresIn: in.ExpiresIn,
	}), nil
}

// SendEmailVerification mails the caller a link that proves the address of their account. product is not read. A newer
// app calls StartProof.
func (c olderCalls) SendEmailVerification(ctx context.Context, req *connect.Request[identitypb.SendEmailVerificationRequest]) (*connect.Response[identitypb.SendEmailVerificationResponse], error) {
	if err := c.older.SendVerification(ctx, req.Msg.GetReturnTo()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SendEmailVerificationResponse{}), nil
}

// VerifyEmail proves the address of the caller's account by the link in the mail. A newer app calls FinishProof.
func (c olderCalls) VerifyEmail(ctx context.Context, req *connect.Request[identitypb.VerifyEmailRequest]) (*connect.Response[identitypb.VerifyEmailResponse], error) {
	me, err := c.older.VerifyAddress(ctx, req.Msg.GetToken())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyEmailResponse{User: accountProto(me, "")}), nil
}

// RequestEmailChange mails a link to an address that shall take the place of the account's. A newer app calls
// StartProof.
func (c olderCalls) RequestEmailChange(ctx context.Context, req *connect.Request[identitypb.RequestEmailChangeRequest]) (*connect.Response[identitypb.RequestEmailChangeResponse], error) {
	if err := c.older.AskChange(ctx, req.Msg.GetNewEmail(), req.Msg.GetCurrentPassword()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestEmailChangeResponse{}), nil
}

// ConfirmEmailChange puts the new address in the place of the old one. A newer app calls AddIdentifier with main set, or
// UpdateIdentifier for an address the account has already.
func (c olderCalls) ConfirmEmailChange(ctx context.Context, req *connect.Request[identitypb.ConfirmEmailChangeRequest]) (*connect.Response[identitypb.ConfirmEmailChangeResponse], error) {
	me, err := c.older.ConfirmChange(ctx, req.Msg.GetToken())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ConfirmEmailChangeResponse{User: accountProto(me, "")}), nil
}

// RequestPhoneVerification texts a code to a number the caller wants on their account. A newer app calls StartProof.
func (c olderCalls) RequestPhoneVerification(ctx context.Context, req *connect.Request[identitypb.RequestPhoneVerificationRequest]) (*connect.Response[identitypb.RequestPhoneVerificationResponse], error) {
	if err := c.older.AskPhone(ctx, req.Msg.GetPhoneNumber()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestPhoneVerificationResponse{}), nil
}

// VerifyPhoneCode puts the number on the caller's account. A newer app calls AddIdentifier.
func (c olderCalls) VerifyPhoneCode(ctx context.Context, req *connect.Request[identitypb.VerifyPhoneCodeRequest]) (*connect.Response[identitypb.VerifyPhoneCodeResponse], error) {
	me, err := c.older.VerifyPhone(ctx, req.Msg.GetPhoneNumber(), req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyPhoneCodeResponse{User: accountProto(me, "")}), nil
}

// RemovePhone takes the number off the caller's account. A newer app calls RemoveIdentifier.
func (c olderCalls) RemovePhone(ctx context.Context, _ *connect.Request[identitypb.RemovePhoneRequest]) (*connect.Response[identitypb.RemovePhoneResponse], error) {
	me, err := c.older.RemovePhone(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemovePhoneResponse{User: accountProto(me, "")}), nil
}

// RequestRecoveryEmail mails a code to an address that shall only get the account back. A newer app calls StartProof.
func (c olderCalls) RequestRecoveryEmail(ctx context.Context, req *connect.Request[identitypb.RequestRecoveryEmailRequest]) (*connect.Response[identitypb.RequestRecoveryEmailResponse], error) {
	if err := c.older.AskRecovery(ctx, req.Msg.GetEmail()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestRecoveryEmailResponse{}), nil
}

// VerifyRecoveryEmail adds that address, and answers with all of them. A newer app calls AddIdentifier.
func (c olderCalls) VerifyRecoveryEmail(ctx context.Context, req *connect.Request[identitypb.VerifyRecoveryEmailRequest]) (*connect.Response[identitypb.VerifyRecoveryEmailResponse], error) {
	all, err := c.older.VerifyRecovery(ctx, req.Msg.GetEmail(), req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyRecoveryEmailResponse{RecoveryEmails: olderRecoveryProto(all.Emails)}), nil
}

// ListRecoveryEmails lists the addresses that only get the caller's account back. hold_until is 0 where the account is
// not held. A newer app calls ListIdentifiers.
func (c olderCalls) ListRecoveryEmails(ctx context.Context, _ *connect.Request[identitypb.ListRecoveryEmailsRequest]) (*connect.Response[identitypb.ListRecoveryEmailsResponse], error) {
	all, err := c.older.Recovery(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ListRecoveryEmailsResponse{
		RecoveryEmails: olderRecoveryProto(all.Emails), HoldUntil: all.HoldUntilMs,
	}), nil
}

// RemoveRecoveryEmail takes one of them off, and answers with those left. A newer app calls RemoveIdentifier.
func (c olderCalls) RemoveRecoveryEmail(ctx context.Context, req *connect.Request[identitypb.RemoveRecoveryEmailRequest]) (*connect.Response[identitypb.RemoveRecoveryEmailResponse], error) {
	left, err := c.older.RemoveRecovery(ctx, req.Msg.GetEmail())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveRecoveryEmailResponse{RecoveryEmails: olderRecoveryProto(left.Emails)}), nil
}

// LinkIdentity adds an account at a provider to the caller's account. code_verifier is not read, as BeginOAuthLogin
// says. Only the session that began the way to the provider ends it here. A newer app calls AddIdentifier.
func (c olderCalls) LinkIdentity(ctx context.Context, req *connect.Request[identitypb.LinkIdentityRequest]) (*connect.Response[identitypb.LinkIdentityResponse], error) {
	added, err := c.older.Link(ctx, olderBack(
		req.Msg.GetProvider(), req.Msg.GetRedirectUri(), req.Msg.GetStateToken(), req.Msg.GetState(), req.Msg.GetCode(), ""))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.LinkIdentityResponse{Identity: olderLinkProto(added)}), nil
}

// ListLinkedIdentities lists the caller's accounts at providers. A newer app calls ListIdentifiers.
func (c olderCalls) ListLinkedIdentities(ctx context.Context, _ *connect.Request[identitypb.ListLinkedIdentitiesRequest]) (*connect.Response[identitypb.ListLinkedIdentitiesResponse], error) {
	links, err := c.older.Links(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]*identitypb.LinkedIdentity, len(links))
	for i, link := range links {
		list[i] = olderLinkProto(link)
	}
	return connect.NewResponse(&identitypb.ListLinkedIdentitiesResponse{Identities: list}), nil
}

// UnlinkIdentity takes one of them off. A newer app calls RemoveIdentifier.
func (c olderCalls) UnlinkIdentity(ctx context.Context, req *connect.Request[identitypb.UnlinkIdentityRequest]) (*connect.Response[identitypb.UnlinkIdentityResponse], error) {
	if err := c.older.Unlink(ctx, req.Msg.GetProvider(), req.Msg.GetProviderUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UnlinkIdentityResponse{}), nil
}
