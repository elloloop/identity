package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// attachedLoginProto is an attached login as the admins of its company see it: the end of a number, and never all of
// it, as it is the person's own. When it was last used is left out: a company is not told when its people sign in.
func attachedLoginProto(login identity.AttachedLogin) *identitypb.AttachedLogin {
	return &identitypb.AttachedLogin{
		Id:      login.ID,
		Kind:    identifierKindProto(login.Kind),
		Shown:   identity.Hidden(login.Kind, login.Value),
		AddedAt: msToTimestamp(login.AddedAtMs),
	}
}

// attachedIdentifierProto is an attached login as its holder sees it in the list of what signs in to their account.
// unusedDays is how long the project lets one go unused. What says that a way can be the main one, be found, be
// offered or be asked for release stays unset, as this one can only be removed.
func attachedIdentifierProto(login identity.AttachedLogin, unusedDays int) *identitypb.Identifier {
	return &identitypb.Identifier{
		Id:            login.ID,
		Kind:          identifierKindProto(login.Kind),
		Value:         login.Value,
		Use:           useProto(identity.ForSignIn),
		AddedAt:       msToTimestamp(login.AddedAtMs),
		LastUsedAt:    msToTimestamp(login.LastUsedAtMs),
		Attached:      true,
		UnderTenantId: login.TenantID,
		StopsAt:       msToTimestamp(login.StopsAtMs(unusedDays)),
	}
}
