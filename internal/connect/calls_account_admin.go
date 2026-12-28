package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// CreateUser makes an account for somebody, for an admin of the project. tenant_id is not read: a place in a company is
// given by an invitation of that company.
func (c accountCalls) CreateUser(ctx context.Context, req *connect.Request[identitypb.CreateUserRequest]) (*connect.Response[identitypb.CreateUserResponse], error) {
	u, password, err := c.accounts.CreateUser(ctx, account.NewUser{
		Email:     req.Msg.GetEmail(),
		Username:  req.Msg.GetUsername(),
		Name:      req.Msg.GetName(),
		AvatarURL: req.Msg.GetAvatarUrl(),
		Role:      req.Msg.GetRole(),
	})
	if err != nil {
		return nil, err
	}
	answer := connect.NewResponse(&identitypb.CreateUserResponse{User: accountProto(&u, ""), TemporaryPassword: password})
	if password != "" {
		answer.Header().Set("Cache-Control", "no-store")
	}
	return answer, nil
}

// GetUser returns an account of the project, without the language of its holder, which is between them and the product.
// tenant_id is not read: whoever looks is an admin of the project and sees all of it.
func (c accountCalls) GetUser(ctx context.Context, req *connect.Request[identitypb.GetUserRequest]) (*connect.Response[identitypb.GetUserResponse], error) {
	u, err := c.accounts.UserOf(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetUserResponse{User: accountProto(&u, "")}), nil
}

// ListUsers lists accounts of the project. tenant_id is not read.
func (c accountCalls) ListUsers(ctx context.Context, req *connect.Request[identitypb.ListUsersRequest]) (*connect.Response[identitypb.ListUsersResponse], error) {
	status, err := statusAsked(req.Msg.GetStatusFilter())
	if err != nil {
		return nil, err
	}
	kinds, err := kindsAsked(req.Msg.GetKind())
	if err != nil {
		return nil, err
	}
	page, err := c.accounts.Users(ctx, account.UserQuery{
		Text:   req.Msg.GetSearch(),
		Status: status,
		Kinds:  kinds,
		Cursor: req.Msg.GetCursor(),
		Limit:  int(req.Msg.GetLimit()),
	})
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ListUsersResponse{NextCursor: page.Next, TotalCount: intToProtoInt32(page.Total)}
	for i := range page.Users {
		answer.Users = append(answer.Users, accountProto(&page.Users[i], ""))
	}
	return connect.NewResponse(answer), nil
}

// statusAsked is the status a list of accounts is asked for, empty for every one. It refuses one the contract does not
// know.
func statusAsked(status identitypb.UserStatus) (string, error) {
	word := protoToUserStatusString(status)
	if word == "" && status != identitypb.UserStatus_USER_STATUS_UNSPECIFIED {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "status_filter: there is no such status")
	}
	return word, nil
}

// kindsAsked are the kinds of accounts a list is asked for: people where none is named, and none for all of them. It
// refuses one the contract does not know.
func kindsAsked(kind identitypb.UserKindFilter) ([]string, error) {
	switch kind {
	case identitypb.UserKindFilter_USER_KIND_FILTER_UNSPECIFIED, identitypb.UserKindFilter_USER_KIND_FILTER_HUMAN:
		return []string{identity.UserKindHuman}, nil
	case identitypb.UserKindFilter_USER_KIND_FILTER_NON_HUMAN:
		return []string{identity.UserKindNonHuman}, nil
	case identitypb.UserKindFilter_USER_KIND_FILTER_ALL:
		return nil, nil
	default:
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AccountFieldInvalid, "kind: there is no such kind")
	}
}

// UpdateUser changes the name, the picture or the role of an account. An empty field leaves what is there. tenant_id is
// not read.
func (c accountCalls) UpdateUser(ctx context.Context, req *connect.Request[identitypb.UpdateUserRequest]) (*connect.Response[identitypb.UpdateUserResponse], error) {
	u, err := c.accounts.UpdateUser(ctx, req.Msg.GetUserId(), account.UserPatch{
		Name:      req.Msg.GetName(),
		AvatarURL: req.Msg.GetAvatarUrl(),
		Role:      req.Msg.GetRole(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateUserResponse{User: accountProto(&u, "")}), nil
}

// SetUserQuota sets how much an account may store.
func (c accountCalls) SetUserQuota(ctx context.Context, req *connect.Request[identitypb.SetUserQuotaRequest]) (*connect.Response[identitypb.SetUserQuotaResponse], error) {
	if err := c.accounts.SetUserQuota(ctx, req.Msg.GetUserId(), req.Msg.GetQuotaBytes()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetUserQuotaResponse{}), nil
}

// DeactivateUser takes an account out of use.
func (c accountCalls) DeactivateUser(ctx context.Context, req *connect.Request[identitypb.DeactivateUserRequest]) (*connect.Response[identitypb.DeactivateUserResponse], error) {
	if err := c.accounts.DeactivateUser(ctx, req.Msg.GetUserId(), req.Msg.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeactivateUserResponse{}), nil
}

// ReactivateUser brings an account back that is out of use.
func (c accountCalls) ReactivateUser(ctx context.Context, req *connect.Request[identitypb.ReactivateUserRequest]) (*connect.Response[identitypb.ReactivateUserResponse], error) {
	if err := c.accounts.ReactivateUser(ctx, req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReactivateUserResponse{}), nil
}

// DeleteUser deletes an account for good. tenant_id is not read.
func (c accountCalls) DeleteUser(ctx context.Context, req *connect.Request[identitypb.DeleteUserRequest]) (*connect.Response[identitypb.DeleteUserResponse], error) {
	if err := c.accounts.DeleteUser(ctx, req.Msg.GetUserId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteUserResponse{}), nil
}
