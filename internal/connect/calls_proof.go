package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/assurance"
)

// proofCalls serves the calls that prove something, and the older ones that make an account or approve an action. What
// comes in is a secret more often than not, so nothing of a request is logged here or put in an error, and nothing on
// the way may keep an answer that holds a token or names a proof.
type proofCalls struct {
	proof *proof.Service
}

// FindWays says how somebody may sign in with an address, or into a company. It answers the same for an address nobody
// holds.
func (c proofCalls) FindWays(ctx context.Context, req *connect.Request[identitypb.FindWaysRequest]) (*connect.Response[identitypb.FindWaysResponse], error) {
	options, err := c.proof.FindWays(ctx, req.Msg.GetAddress(), req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	offered := make([]*identitypb.WayOption, len(options))
	for i, option := range options {
		offered[i] = wayOptionProto(option)
	}
	return connect.NewResponse(&identitypb.FindWaysResponse{Options: offered}), nil
}

// StartProof begins a proof.
func (c proofCalls) StartProof(ctx context.Context, req *connect.Request[identitypb.StartProofRequest]) (*connect.Response[identitypb.StartProofResponse], error) {
	start := *proofStartOf(req.Msg)
	if err := c.proof.Assured(ctx, start, req.Header().Get(assurance.HeaderName)); err != nil {
		return nil, err
	}
	asked, err := c.proof.StartProof(ctx, start)
	if err != nil {
		return nil, err
	}
	return unstored(proofAskedProto(asked)), nil
}

// FinishProof takes the answer to a proof, or a choice after one.
func (c proofCalls) FinishProof(ctx context.Context, req *connect.Request[identitypb.FinishProofRequest]) (*connect.Response[identitypb.FinishProofResponse], error) {
	finish := proofFinishOf(req.Msg)
	if finish.Start != nil {
		if err := c.proof.Assured(ctx, *finish.Start, req.Header().Get(assurance.HeaderName)); err != nil {
			return nil, err
		}
	}
	result, err := c.proof.FinishProof(ctx, finish)
	if err != nil {
		return nil, err
	}
	answer, err := proofResultProto(result)
	if err != nil {
		return nil, err
	}
	return unstored(answer), nil
}

// PasswordSignup makes an account with an address and a password.
func (c proofCalls) PasswordSignup(ctx context.Context, req *connect.Request[identitypb.PasswordSignupRequest]) (*connect.Response[identitypb.PasswordSignupResponse], error) {
	bornMs, err := proofBornMs(req.Msg.GetDateOfBirthMs(), req.Msg.DateOfBirthUnixMs)
	if err != nil {
		return nil, err
	}
	made, err := c.proof.PasswordSignup(ctx, proof.Newcomer{
		Typed:         req.Msg.GetEmail(),
		Recovery:      req.Msg.GetRecoveryEmail(),
		Password:      req.Msg.GetPassword(),
		DateOfBirthMs: bornMs,
		Market:        req.Msg.GetMarket(),
		Assurance:     req.Header().Get(assurance.HeaderName),
		ReturnTo:      req.Msg.GetReturnTo(),
	})
	if err != nil {
		return nil, err
	}
	in := proofFirstSession(made)
	return unstored(&identitypb.PasswordSignupResponse{
		User:         accountProto(made.User, ""),
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	}), nil
}

// UsernameSignup makes an account with a username and a password.
func (c proofCalls) UsernameSignup(ctx context.Context, req *connect.Request[identitypb.UsernameSignupRequest]) (*connect.Response[identitypb.UsernameSignupResponse], error) {
	bornMs, err := proofBornMs(req.Msg.GetDateOfBirthMs(), req.Msg.DateOfBirthUnixMs)
	if err != nil {
		return nil, err
	}
	made, err := c.proof.UsernameSignup(ctx, proof.Newcomer{
		Typed:         req.Msg.GetUsername(),
		Name:          req.Msg.GetName(),
		Password:      req.Msg.GetPassword(),
		DateOfBirthMs: bornMs,
		Market:        req.Msg.GetMarket(),
		Assurance:     req.Header().Get(assurance.HeaderName),
	})
	if err != nil {
		return nil, err
	}
	in := proofFirstSession(made)
	return unstored(&identitypb.UsernameSignupResponse{
		User:         accountProto(made.User, ""),
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	}), nil
}

// BeginPasskeySignup makes the options for a new account's passkey and sends a code to its address.
func (c proofCalls) BeginPasskeySignup(ctx context.Context, req *connect.Request[identitypb.BeginPasskeySignupRequest]) (*connect.Response[identitypb.BeginPasskeySignupResponse], error) {
	options, id, err := c.proof.BeginPasskeySignup(ctx,
		req.Msg.GetEmail(), req.Header().Get(assurance.HeaderName))
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.BeginPasskeySignupResponse{OptionsJson: options, ChallengeId: id}), nil
}

// CompletePasskeySignup makes the account once the passkey fits and the code is right.
func (c proofCalls) CompletePasskeySignup(ctx context.Context, req *connect.Request[identitypb.CompletePasskeySignupRequest]) (*connect.Response[identitypb.CompletePasskeySignupResponse], error) {
	made, err := c.proof.CompletePasskeySignup(ctx, proof.KeyNewcomer{
		ID:         req.Msg.GetChallengeId(),
		Credential: req.Msg.GetCredentialJson(),
		Email:      req.Msg.GetEmail(),
		Device:     req.Msg.GetDeviceName(),
		Code:       req.Msg.GetOtpCode(),
	})
	if err != nil {
		return nil, err
	}
	in := proofFirstSession(made)
	return unstored(&identitypb.CompletePasskeySignupResponse{
		User:         accountProto(made.User, ""),
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	}), nil
}

// SignInAnonymously makes an account without a name and a session for it.
func (c proofCalls) SignInAnonymously(ctx context.Context, req *connect.Request[identitypb.SignInAnonymouslyRequest]) (*connect.Response[identitypb.SignInAnonymouslyResponse], error) {
	made, err := c.proof.SignInAnonymously(ctx, req.Header().Get(assurance.HeaderName))
	if err != nil {
		return nil, err
	}
	in := proofFirstSession(made)
	return unstored(&identitypb.SignInAnonymouslyResponse{
		User:         accountProto(made.User, ""),
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	}), nil
}

// UpgradeAnonymousAccount gives an account without a name its first one.
func (c proofCalls) UpgradeAnonymousAccount(ctx context.Context, req *connect.Request[identitypb.UpgradeAnonymousAccountRequest]) (*connect.Response[identitypb.UpgradeAnonymousAccountResponse], error) {
	first := proofFirstWayOf(req.Msg)
	first.Assurance = req.Header().Get(assurance.HeaderName)
	named, err := c.proof.UpgradeAnonymousAccount(ctx, first)
	if err != nil {
		return nil, err
	}
	in := proofFirstSession(named)
	return unstored(&identitypb.UpgradeAnonymousAccountResponse{
		User:         accountProto(named.User, ""),
		AccessToken:  in.AccessToken,
		RefreshToken: in.RefreshToken,
		ExpiresIn:    intToProtoInt32(int(in.ExpiresIn)),
	}), nil
}

// BeginReauthentication asks for a passkey bound to one action.
func (c proofCalls) BeginReauthentication(ctx context.Context, req *connect.Request[identitypb.BeginReauthenticationRequest]) (*connect.Response[identitypb.BeginReauthenticationResponse], error) {
	options, id, err := c.proof.BeginReauthentication(ctx, proof.Action{
		Name: req.Msg.GetAction(), ResourceID: req.Msg.GetResourceId(),
	})
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.BeginReauthenticationResponse{OptionsJson: options, ChallengeId: id}), nil
}

// VerifyReauthentication checks the approval and says who gave it.
func (c proofCalls) VerifyReauthentication(ctx context.Context, req *connect.Request[identitypb.VerifyReauthenticationRequest]) (*connect.Response[identitypb.VerifyReauthenticationResponse], error) {
	userID, err := c.proof.VerifyReauthentication(ctx, req.Msg.GetChallengeId(), req.Msg.GetCredentialJson(), proof.Action{
		Name: req.Msg.GetAction(), ResourceID: req.Msg.GetResourceId(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.VerifyReauthenticationResponse{UserId: userID}), nil
}

// proofFirstSession is the session a new account got, or one without tokens where the person proves an address first.
func proofFirstSession(made proof.SignedUp) identity.SignedIn {
	if made.Session == nil {
		return identity.SignedIn{}
	}
	return *made.Session
}

// proofBornMs reads a date of birth from its two fields. In the older one zero means that there is none.
func proofBornMs(older int64, newer *int64) (*int64, error) {
	bornMs, err := dateOfBirthInput(older, newer)
	if err != nil {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid,
			"The request gives two dates of birth that differ. Send one.")
	}
	return bornMs, nil
}
