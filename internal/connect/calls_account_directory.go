package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// LookupUsers finds accounts by address for a service that shows its key. It answers with the address that was asked
// and nothing else the account is known by, so nobody learns from it that two addresses are one person.
func (c accountCalls) LookupUsers(ctx context.Context, req *connect.Request[identitypb.LookupUsersRequest]) (*connect.Response[identitypb.LookupUsersResponse], error) {
	found, err := c.accounts.LookupUsers(ctx, req.Msg.GetEmails(), req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	users := make([]*identitypb.DirectoryUser, 0, len(found))
	for _, one := range found {
		users = append(users, &identitypb.DirectoryUser{
			Id:               one.User.ID,
			Email:            one.Address,
			Name:             one.User.Name,
			AvatarUrl:        one.User.AvatarURL,
			EmailVerified:    one.Proved,
			RequestedEmails:  one.Asked,
			NonHumanIdentity: one.User.IsNonHumanIdentity(),
		})
	}
	return connect.NewResponse(&identitypb.LookupUsersResponse{Users: users}), nil
}

// ClassifyAccounts says whether one or two accounts are active people known to be adults or minors, in the order asked.
func (c accountCalls) ClassifyAccounts(ctx context.Context, req *connect.Request[identitypb.ClassifyAccountsRequest]) (*connect.Response[identitypb.ClassifyAccountsResponse], error) {
	classified, err := c.accounts.ClassifyAccounts(ctx, req.Msg.GetUserIds())
	if err != nil {
		return nil, err
	}
	accounts := make([]*identitypb.ClassifiedAccount, 0, len(classified))
	for _, one := range classified {
		accounts = append(accounts, classificationProto(one))
	}
	return connect.NewResponse(&identitypb.ClassifyAccountsResponse{Accounts: accounts}), nil
}
