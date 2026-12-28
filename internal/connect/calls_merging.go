package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/merging"
)

// mergingCalls serves the call that makes one account of two, and those about passwords for apps that know only an
// address and a password.
type mergingCalls struct {
	merging      *merging.Service
	appPasswords *apppassword.Service
}

// MergeAccounts merges another account of the caller into theirs.
func (c mergingCalls) MergeAccounts(ctx context.Context, req *connect.Request[identitypb.MergeAccountsRequest]) (*connect.Response[identitypb.MergeAccountsResponse], error) {
	u, err := c.merging.MergeAccounts(ctx, req.Msg.GetProofId(), req.Msg.GetTakeAddress())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.MergeAccountsResponse{
		User: accountProto(u, ""), // Only GetCurrentUser says the language.
	}), nil
}

// CreateAppPassword makes a password for one app and shows it this once.
func (c mergingCalls) CreateAppPassword(ctx context.Context, req *connect.Request[identitypb.CreateAppPasswordRequest]) (*connect.Response[identitypb.CreateAppPasswordResponse], error) {
	made, secret, err := c.appPasswords.Create(ctx, apppassword.Wanted{
		Name: req.Msg.GetName(), IdentifierID: req.Msg.GetIdentifierId(), Resource: req.Msg.GetResource(),
	})
	if err != nil {
		return nil, err
	}
	return unstored(&identitypb.CreateAppPasswordResponse{Password: secret, AppPassword: appPasswordProto(made)}), nil
}

// ListAppPasswords lists the caller's app passwords that work.
func (c mergingCalls) ListAppPasswords(ctx context.Context, _ *connect.Request[identitypb.ListAppPasswordsRequest]) (*connect.Response[identitypb.ListAppPasswordsResponse], error) {
	live, err := c.appPasswords.List(ctx)
	if err != nil {
		return nil, err
	}
	list := make([]*identitypb.AppPassword, len(live))
	for i, p := range live {
		list[i] = appPasswordProto(p)
	}
	return connect.NewResponse(&identitypb.ListAppPasswordsResponse{AppPasswords: list}), nil
}

// RevokeAppPassword ends one of the caller's app passwords.
func (c mergingCalls) RevokeAppPassword(ctx context.Context, req *connect.Request[identitypb.RevokeAppPasswordRequest]) (*connect.Response[identitypb.RevokeAppPasswordResponse], error) {
	if err := c.appPasswords.Revoke(ctx, req.Msg.GetAppPasswordId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RevokeAppPasswordResponse{}), nil
}

// CheckAppPassword tells a mail service whose an address and a password are. A wrong address or password is an answer
// too, with nothing in it.
func (c mergingCalls) CheckAppPassword(ctx context.Context, req *connect.Request[identitypb.CheckAppPasswordRequest]) (*connect.Response[identitypb.CheckAppPasswordResponse], error) {
	found, err := c.appPasswords.Check(ctx, req.Msg.GetAddress(), req.Msg.GetPassword())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CheckAppPasswordResponse{
		UserId: found.UserID, AppPasswordId: found.AppPasswordID, TenantId: found.TenantID,
	}), nil
}
