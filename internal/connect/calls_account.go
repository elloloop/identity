package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
)

// accountCalls serves the calls about accounts: the names and the other ways into one, the profile, the export and the
// end of it, and what the admins of a project and the owners in the console do to accounts.
type accountCalls struct {
	accounts   *account.Service
	sessions   *session.Service
	identities *nonhuman.Service
	assurance  Assurance
	lists      ownLists
}

// ownLists are the calls of the other areas that list what somebody has there.
type ownLists interface {
	ListMyPrograms(context.Context, *connect.Request[identitypb.ListMyProgramsRequest]) (*connect.Response[identitypb.ListMyProgramsResponse], error)
	ListMyTenants(context.Context, *connect.Request[identitypb.ListMyTenantsRequest]) (*connect.Response[identitypb.ListMyTenantsResponse], error)
	ListMyApps(context.Context, *connect.Request[identitypb.ListMyAppsRequest]) (*connect.Response[identitypb.ListMyAppsResponse], error)
	ListAppPasswords(context.Context, *connect.Request[identitypb.ListAppPasswordsRequest]) (*connect.Response[identitypb.ListAppPasswordsResponse], error)
}

// Assurance refuses a call that came without the app's word that it is a genuine one, where the project or the host
// asks for that word. endpoint is the name it is asked for by.
type Assurance interface {
	Assured(ctx context.Context, endpoint, token string) error
}

// AddIdentifier adds what the caller proved to their account, beside what it has or in place of one of its names. A name
// somebody else holds is refused with what to do next, and with the proof, which is good for a merge still.
func (c accountCalls) AddIdentifier(ctx context.Context, req *connect.Request[identitypb.AddIdentifierRequest]) (*connect.Response[identitypb.AddIdentifierResponse], error) {
	use, ok := useFromProto(req.Msg.GetUse())
	if !ok {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid, "An identifier is for signing in or for recovery.")
	}
	added, err := c.accounts.ReplaceIdentifier(ctx, req.Msg.GetProofId(), use, req.Msg.GetMain(), req.Msg.GetReplacesIdentifierId())
	if err != nil {
		return nil, err
	}
	listed, err := c.listedIdentifier(ctx, added.ID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.AddIdentifierResponse{Identifier: listed}), nil
}

// listedIdentifier is one of the caller's identifiers as the list of them shows it, with the company it is under.
func (c accountCalls) listedIdentifier(ctx context.Context, identifierID string) (*identitypb.Identifier, error) {
	listed, err := c.accounts.Identifier(ctx, identifierID)
	if err != nil {
		return nil, err
	}
	return identifierProto(listed, identity.ProjectOf(ctx).Ways.AttachedUnusedDays), nil
}

// ListIdentifiers lists what signs in to the caller's account, what a company offers it, and what one took back from it.
func (c accountCalls) ListIdentifiers(ctx context.Context, req *connect.Request[identitypb.ListIdentifiersRequest]) (*connect.Response[identitypb.ListIdentifiersResponse], error) {
	listing, err := c.accounts.Identifiers(ctx)
	if err != nil {
		return nil, err
	}
	identifiers := make([]*identitypb.Identifier, 0, len(listing.Identifiers))
	for _, l := range listing.Identifiers {
		identifiers = append(identifiers, identifierProto(l, listing.UnusedDays))
	}
	return connect.NewResponse(&identitypb.ListIdentifiersResponse{
		Identifiers: identifiers, RecoveryHoldUntil: msToTimestamp(listing.HoldUntilMs),
	}), nil
}

// UpdateIdentifier makes an identifier the main one, changes what it is for, takes an offered one, or asks a company to
// let the account go by it.
func (c accountCalls) UpdateIdentifier(ctx context.Context, req *connect.Request[identitypb.UpdateIdentifierRequest]) (*connect.Response[identitypb.UpdateIdentifierResponse], error) {
	changes := account.Changes{
		Main: req.Msg.Main, Findable: req.Msg.Findable, Accept: req.Msg.Accept, AskRelease: req.Msg.AskRelease,
	}
	if req.Msg.Use != nil {
		use, ok := useFromProto(req.Msg.GetUse())
		if !ok {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierChangeInvalid, "An identifier is for signing in or for recovery.")
		}
		changes.Use = &use
	}
	if err := c.accounts.UpdateIdentifier(ctx, req.Msg.GetIdentifierId(), changes); err != nil {
		return nil, err
	}
	listed, err := c.listedIdentifier(ctx, req.Msg.GetIdentifierId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.UpdateIdentifierResponse{Identifier: listed}), nil
}

// RemoveIdentifier takes a name off the caller's account.
func (c accountCalls) RemoveIdentifier(ctx context.Context, req *connect.Request[identitypb.RemoveIdentifierRequest]) (*connect.Response[identitypb.RemoveIdentifierResponse], error) {
	if err := c.accounts.RemoveIdentifier(ctx, req.Msg.GetIdentifierId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RemoveIdentifierResponse{}), nil
}
