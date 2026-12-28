package app

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/internal/ways"
)

// The types of this file say what one area offers in the words of another. They hold the places of the areas, as the
// one behind may be made later.

// ceremonies asks devices for passkeys on behalf of an account that exists.
type ceremonies struct{ a *areas }

func (c ceremonies) BeginAdd(ctx context.Context, userID, label, shown string) (optionsJSON, challengeID string, err error) {
	return c.a.ways.Ceremonies().BeginAdd(ctx, ways.NewKey{UserID: userID, Label: label, Shown: shown})
}

func (c ceremonies) CheckAdd(ctx context.Context, challengeID, credentialJSON, userID, device string, approves bool) (identity.Proven, error) {
	return c.a.ways.Ceremonies().CheckAdd(ctx, challengeID, credentialJSON, ways.NewKey{UserID: userID, Device: device, Approves: approves})
}

func (c ceremonies) BeginNamed(ctx context.Context, userID, credentialID string) (optionsJSON, challengeID string, err error) {
	return c.a.ways.Ceremonies().BeginNamed(ctx, userID, credentialID)
}

func (c ceremonies) CheckNamed(ctx context.Context, challengeID, credentialJSON, userID, credentialID string) (identity.Proven, error) {
	return c.a.ways.Ceremonies().CheckNamed(ctx, challengeID, credentialJSON, userID, credentialID)
}

// inviter invites somebody to a project's app, for an admin who makes an account in the older way.
type inviter struct{ a *areas }

func (i inviter) Invite(ctx context.Context, email, name, role string) (identity.User, error) {
	welcomed, err := i.a.member.InviteUser(ctx, member.ToWelcome{Email: email, Name: name, Role: role})
	return welcomed.User, err
}

// appPeople reads the people whom an app is told about.
type appPeople struct{ a *areas }

func (p appPeople) Account(ctx context.Context, userID string) (*identity.User, error) {
	return p.a.account.User(ctx, userID)
}

func (p appPeople) Standing(ctx context.Context, userID string) (identity.Claims, error) {
	return p.a.account.Standing(ctx, userID)
}

// companyPeople reads and gives names on behalf of a company.
type companyPeople struct{ a *areas }

func (p companyPeople) Lock(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	return p.a.account.Lock(ctx, userIDs...)
}

func (p companyPeople) Of(ctx context.Context, userID string) ([]identity.Identifier, error) {
	return p.a.account.Of(ctx, userID)
}

func (p companyPeople) Typed(ctx context.Context, kind, typed string) (identity.Name, error) {
	return p.a.account.Typed(ctx, kind, typed)
}

func (p companyPeople) Some(ctx context.Context, userIDs ...string) ([]identity.User, error) {
	return p.a.account.Some(ctx, userIDs...)
}

func (p companyPeople) Offer(ctx context.Context, userID string, address identity.Name, o tenant.Offering) (given *identity.Identifier, changed bool, err error) {
	return p.a.account.Offer(ctx, userID, address, o.TenantID, o.AtOnce, o.MovesPlace)
}

func (p companyPeople) GiveName(ctx context.Context, identityID string, address identity.Name, tenantID string) (given *identity.Identifier, changed bool, err error) {
	return p.a.account.GiveName(ctx, identityID, address, tenantID)
}

func (p companyPeople) KeepAddress(ctx context.Context, address identity.Name, also []string, row identity.KeptAddress) (kept *identity.KeptAddress, changed bool, err error) {
	return p.a.account.KeepAddress(ctx, address, also, row)
}

func (p companyPeople) FreeAddress(ctx context.Context, tenantID string, address identity.Name) (*identity.KeptAddress, error) {
	return p.a.account.FreeAddress(ctx, tenantID, address)
}

func (p companyPeople) KeepElsewhere(ctx context.Context, tenantID, from, to string, stay bool) error {
	return p.a.account.KeepElsewhere(ctx, tenantID, from, to, stay)
}

func (p companyPeople) KeepNone(ctx context.Context, tenantID, domain string) error {
	return p.a.account.KeepNone(ctx, tenantID, domain)
}

// Rename gives identifiers another value, one after the other, and says how many of them joined another of the same
// account. An error ends it: the transaction it is in goes with it, so nothing counts.
func (p companyPeople) Rename(ctx context.Context, names []tenant.Renaming) (joined int, err error) {
	for _, name := range names {
		one, err := p.a.account.Revalue(ctx, name.UserID, name.IdentifierID, name.Value)
		if err != nil {
			return 0, err
		}
		if one {
			joined++
		}
	}
	return joined, nil
}
