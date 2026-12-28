package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
)

// GetCurrentUser returns the caller's account as their session may read it. A session that only a company opened gets
// the few fields that company may see, and never the account's other names.
func (c accountCalls) GetCurrentUser(ctx context.Context, _ *connect.Request[identitypb.GetCurrentUserRequest]) (*connect.Response[identitypb.GetCurrentUserResponse], error) {
	if identity.CallerOf(ctx).Claims.Kind == identity.ClaimNonHuman {
		self, err := c.identities.Self(ctx)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&identitypb.GetCurrentUserResponse{User: nonHumanProto(self)}), nil
	}
	me, err := c.accounts.Me(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetCurrentUserResponse{User: accountProto(&me.User, me.Language)}), nil
}

// UpdateProfile changes the caller's name, picture and language.
func (c accountCalls) UpdateProfile(ctx context.Context, req *connect.Request[identitypb.UpdateProfileRequest]) (*connect.Response[identitypb.UpdateProfileResponse], error) {
	me, err := c.accounts.UpdateProfile(ctx, account.Profile{
		Name: req.Msg.GetName(), AvatarURL: req.Msg.GetAvatarUrl(), Language: req.Msg.GetLanguage(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateProfileResponse{User: accountProto(&me.User, me.Language)}), nil
}

// SetAccountMarket keeps the country or market the caller's account belongs to.
func (c accountCalls) SetAccountMarket(ctx context.Context, req *connect.Request[identitypb.SetAccountMarketRequest]) (*connect.Response[identitypb.SetAccountMarketResponse], error) {
	me, err := c.accounts.SetMarket(ctx, req.Msg.GetMarket())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetAccountMarketResponse{User: accountProto(&me.User, me.Language)}), nil
}

// ExportMyData gives the caller everything the service keeps about them. No cache on the way keeps the answer, as it is
// all of somebody's.
func (c accountCalls) ExportMyData(ctx context.Context, _ *connect.Request[identitypb.ExportMyDataRequest]) (*connect.Response[identitypb.ExportMyDataResponse], error) {
	export, err := c.accounts.Export(ctx)
	if err != nil {
		return nil, err
	}
	answer := &identitypb.ExportMyDataResponse{
		FormatVersion: intToProtoInt32(export.Version),
		ExportedAtMs:  export.AtMs,
		User:          accountProto(&export.Me.User, export.Me.Language),
		TotpEnabled:   export.TwoSteps,
	}
	asking := identity.CallerOf(ctx).SID
	for _, session := range export.Sessions {
		answer.Sessions = append(answer.Sessions, storedSessionProto(session, asking))
	}
	for _, passkey := range export.Passkeys {
		answer.Passkeys = append(answer.Passkeys, passkeyInfoProto(passkey))
	}
	for _, listed := range export.Identifiers {
		answer.Identifiers = append(answer.Identifiers, identifierProto(listed, export.UnusedDays))
	}
	for _, line := range export.AuditEvents {
		answer.AuditEvents = append(answer.AuditEvents, auditEventProto(line))
	}
	if err := c.elsewhere(ctx, answer); err != nil {
		return nil, err
	}
	res := connect.NewResponse(answer)
	res.Header().Set("Cache-Control", "no-store")
	return res, nil
}

// elsewhere puts into the copy of somebody's data what the other areas list of them: the programs that act for them,
// their companies, their apps and their app passwords.
func (c accountCalls) elsewhere(ctx context.Context, answer *identitypb.ExportMyDataResponse) error {
	for page := new(identitypb.ListMyProgramsRequest); ; {
		programs, err := c.lists.ListMyPrograms(ctx, connect.NewRequest(page))
		if err != nil {
			return err
		}
		answer.Programs = append(answer.Programs, programs.Msg.GetGrants()...)
		if programs.Msg.GetNextCursor() == "" {
			break
		}
		page = &identitypb.ListMyProgramsRequest{Cursor: programs.Msg.GetNextCursor()}
	}
	tenants, err := c.lists.ListMyTenants(ctx, connect.NewRequest(new(identitypb.ListMyTenantsRequest)))
	if err != nil {
		return err
	}
	opened, err := c.lists.ListMyApps(ctx, connect.NewRequest(new(identitypb.ListMyAppsRequest)))
	if err != nil {
		return err
	}
	passwords, err := c.lists.ListAppPasswords(ctx, connect.NewRequest(new(identitypb.ListAppPasswordsRequest)))
	if err != nil {
		return err
	}
	answer.Tenants, answer.Apps, answer.AppPasswords = tenants.Msg.GetTenants(), opened.Msg.GetApps(), passwords.Msg.GetAppPasswords()
	return nil
}

// DeleteMyAccount has the caller's account deleted after the project's waiting days.
func (c accountCalls) DeleteMyAccount(ctx context.Context, req *connect.Request[identitypb.DeleteMyAccountRequest]) (*connect.Response[identitypb.DeleteMyAccountResponse], error) {
	dueAtMs, err := c.accounts.AskDeletion(ctx, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.DeleteMyAccountResponse{DeletionScheduledAtMs: dueAtMs}), nil
}

// CancelAccountDeletion keeps an account that waits to be deleted.
func (c accountCalls) CancelAccountDeletion(ctx context.Context, _ *connect.Request[identitypb.CancelAccountDeletionRequest]) (*connect.Response[identitypb.CancelAccountDeletionResponse], error) {
	status, err := c.accounts.CallOffDeletion(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CancelAccountDeletionResponse{Status: userStatusToProto(status)}), nil
}
