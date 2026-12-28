package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// owners is the list of people who were invited to own a project, which the console keeps.
type owners struct {
	h *host
	a *areas
}

// Invited says whether an invitation was sent for that list, and refuses one that is on it no more. A host without a
// console has no such list.
func (o owners) Invited(ctx context.Context, inv store.UserInvitation) (bool, error) {
	if o.h.kept.console == nil {
		return false, nil
	}
	user, err := o.a.account.User(ctx, inv.UserID)
	if err != nil {
		return false, err
	}
	if user == nil {
		user = &identity.User{} // Nobody is on the list by an account that is gone, so the console refuses it.
	}
	is, err := o.h.kept.console.InvitedOwner(ctx, &service.InvitationRecord{
		NodeID: inv.ID, Email: inv.Email, InvitedBy: inv.InvitedBy,
	}, user)
	return is, ownerRefused(err)
}

// Redeem makes an account the owner of every project it was invited to own. It joins the transaction, as the console's
// store of members writes in the console's own project, which is the one the account is in. Where somebody else took
// the last of them meanwhile it is refused, which undoes the acceptance.
func (o owners) Redeem(ctx context.Context, userID string) error {
	if o.h.kept.console == nil {
		return nil
	}
	user, err := o.a.account.User(ctx, userID)
	if err != nil {
		return err
	}
	if user == nil {
		return errors.New("the account that was invited to own a project is gone")
	}
	caller := identity.CallerOf(ctx)
	return ownerRefused(o.h.kept.console.RedeemOwnerInvitations(ctx, user, caller.Network, caller.UserAgent))
}

// ownerRefusals are what the console refuses an owner's invitation with, and the reason of each. An app of before knows
// the words, so they stay.
var ownerRefusals = []struct {
	err    error
	code   connect.Code
	reason refusal.Reason
}{
	{service.ErrInvitationUsed, connect.CodeFailedPrecondition, refusal.InvitationNotOpen},
	{service.ErrInvitationExpired, connect.CodeFailedPrecondition, refusal.InvitationExpired},
	{service.ErrOwnerAdmissionDisabled, connect.CodeFailedPrecondition, refusal.InvitationNotOpen},
	{service.ErrPermissionDenied, connect.CodePermissionDenied, refusal.InvitationNotFound},
}

// ownerRefused gives a refusal of the console its reason. Any other error is a fault, and goes back as it is.
func ownerRefused(err error) error {
	for _, one := range ownerRefusals {
		if errors.Is(err, one.err) {
			return identity.Refuse(one.code, one.reason, err.Error())
		}
	}
	return err
}

// consolePeople are the accounts the console asks about by their id or their address: whoever owns a project, and
// whoever is to own one.
//
// An address counts as proved only where its holder proved it. One a company gave opens an account there, and owning a
// project is not the company's to give.
type consolePeople struct{ a *areas }

func (c consolePeople) GetUserInProject(ctx context.Context, projectID, userID string) (*service.User, error) {
	ctx, err := c.a.settings.With(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("reading the project of an account: %w", err)
	}
	u, err := c.a.account.User(ctx, userID)
	if err != nil || u == nil {
		return nil, err
	}
	u.EmailVerified = u.EmailVerified && u.EmailVerifiedAt > 0
	return u, nil
}

// AccountByAddress returns the account that signs in by an address it has proved.
func (c consolePeople) AccountByAddress(ctx context.Context, address string) (*service.User, error) {
	ctx, projectID, err := c.inProject(ctx)
	if err != nil {
		return nil, err
	}
	n, err := c.a.account.Typed(ctx, identity.KindEmail, address)
	if err != nil {
		return nil, err
	}
	held, err := c.a.account.Holder(ctx, n)
	if err != nil {
		return nil, err
	}
	if held == nil || held.State != identity.IdentifierActive || held.Use != identity.ForSignIn || held.ProvedAtMs == 0 {
		return nil, nil //nolint:nilnil // Nobody has the address.
	}
	return c.GetUserInProject(ctx, projectID, held.UserID)
}

// InviteOwner has the area of members invite whoever reads an address.
func (c consolePeople) InviteOwner(ctx context.Context, address string) (service.OwnerInvitation, error) {
	ctx, _, err := c.inProject(ctx)
	if err != nil {
		return service.OwnerInvitation{}, err
	}
	invited, err := c.a.member.InviteOwner(ctx, service.OwnerAdmissionInviter, address)
	var refused *identity.Refusal
	if errors.As(err, &refused) && refused.Reason == refusal.InvitationAddressHeld {
		return service.OwnerInvitation{}, service.ErrOwnerHasAccount
	}
	if err != nil {
		return service.OwnerInvitation{}, err
	}
	return service.OwnerInvitation{
		ID: invited.InvitationID, Token: invited.Token, ExpiresAtMs: invited.ExpiresAtMs,
		UserID: invited.User.ID, Address: invited.Address, Typed: invited.Typed,
	}, nil
}

// MailOwner has the area of members mail that invitation.
func (c consolePeople) MailOwner(ctx context.Context, invited service.OwnerInvitation, project string) (sent bool, err error) {
	ctx, _, err = c.inProject(ctx)
	if err != nil {
		return false, err
	}
	became := c.a.member.MailOwner(ctx, member.WelcomedOwner{
		User: identity.User{ID: invited.UserID}, Typed: invited.Typed, InvitationID: invited.ID, Token: invited.Token,
		ExpiresAtMs: invited.ExpiresAtMs,
	}, project)
	return became == member.MailSent, nil
}

// inProject puts the project the console scoped ctx to where the areas read it.
func (c consolePeople) inProject(ctx context.Context) (context.Context, string, error) {
	scope, err := sectionsOf(ctx)
	if err != nil {
		return nil, "", err
	}
	ctx, err = c.a.settings.With(ctx, scope.ProjectID)
	if err != nil {
		return nil, "", fmt.Errorf("reading the project of the console: %w", err)
	}
	return ctx, scope.ProjectID, nil
}

// servers are the parts that ask this server about somebody else's credential: the clients of apps and the resource
// servers of projects.
type servers struct {
	h *host
	a *areas
}

func (s servers) AppClient(ctx context.Context, clientID, secret string) (bool, error) {
	return s.a.apps.AppClient(ctx, clientID, secret)
}

// ResourceServer says whether secret is the one of a resource server of the project of the context. It takes as long
// where there is no such server.
func (s servers) ResourceServer(ctx context.Context, id, secret string) (bool, error) {
	kept, err := s.h.kept.servers.Get(ctx, id)
	if err != nil {
		return false, fmt.Errorf("reading a resource server: %w", err)
	}
	expected := make([]byte, sha256.Size)
	if kept != nil {
		expected = kept.SecretSHA256
	}
	given := sha256.Sum256([]byte(secret))
	matches := subtle.ConstantTimeCompare(expected, given[:]) == 1
	return kept != nil && matches, nil
}

// Of returns the resource a resource server serves, or "" where the project has no such server.
func (s servers) Of(ctx context.Context, credentialID string) (string, error) {
	kept, err := s.h.kept.servers.Get(ctx, credentialID)
	if err != nil {
		return "", fmt.Errorf("reading a resource server: %w", err)
	}
	if kept == nil {
		return "", nil
	}
	return kept.Resource, nil
}

// Registered says whether a resource has a resource server in the project of the context.
func (s servers) Registered(ctx context.Context, resource string) (bool, error) {
	kept, err := s.h.kept.servers.At(ctx, resource)
	if err != nil {
		return false, fmt.Errorf("reading the server of a resource: %w", err)
	}
	return kept != nil, nil
}
