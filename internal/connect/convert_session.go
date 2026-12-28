package connect

import (
	"errors"
	"slices"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
)

// signedInProto writes a session that was just opened. u is the account as that session may read it. The id of the
// session is in the token alone.
func signedInProto(s identity.SignedIn, u *identity.User) *identitypb.SignedIn {
	return &identitypb.SignedIn{
		User:           accountProto(u, ""),
		AccessToken:    s.AccessToken,
		RefreshToken:   s.RefreshToken,
		ExpiresIn:      intToProtoInt32(int(s.ExpiresIn)),
		Opens:          opensProto(s.Opens),
		NewAccount:     s.NewAccount,
		Tenants:        placesProto(s.Places),
		OwnSteps:       stepsProto(s.OwnSteps),
		TenantId:       s.TenantID,
		OwnWays:        intToProtoInt32(s.OwnWays),
		MarkedWays:     intToProtoInt32(s.MarkedWays),
		NeedsAddress:   s.NeedsAddress,
		HeldByTenantId: s.HeldByTenantID,
	}
}

// opensProto is what a session opens, as the contract has it.
func opensProto(opens string) identitypb.SessionOpens {
	switch opens {
	case identity.OpensAccount:
		return identitypb.SessionOpens_SESSION_OPENS_ACCOUNT
	case identity.OpensTenants:
		return identitypb.SessionOpens_SESSION_OPENS_TENANTS
	default:
		return identitypb.SessionOpens_SESSION_OPENS_UNSPECIFIED
	}
}

// placesProto writes the caller's companies, in the order they came in.
func placesProto(places []identity.Place) []*identitypb.UserTenant {
	tenants := make([]*identitypb.UserTenant, len(places))
	for i, place := range places {
		tenants[i] = placeProto(place)
	}
	return tenants
}

// placeProto writes one company of the caller's, and what they would have to prove to enter it.
func placeProto(p identity.Place) *identitypb.UserTenant {
	return &identitypb.UserTenant{
		TenantId:      p.TenantID,
		Name:          p.Name,
		Role:          p.Role,
		Through:       p.Through,
		Steps:         stepsProto(p.Steps),
		Paused:        p.Paused,
		LastEnteredAt: msToTimestamp(p.LastEnteredAtMs),
		Suspended:     p.Suspended,
		PausedReason:  p.PausedReason,
		EndsAt:        msToTimestamp(p.EndsAtMs),
		LogoUrl:       p.LogoURL,
		Domain:        p.Domain,
		Shut:          p.Shut,
	}
}

// wayOptionProto writes one way a page may offer.
func wayOptionProto(o identity.Option) *identitypb.WayOption {
	pb := &identitypb.WayOption{
		Way:               wayNumber(o.Way),
		Name:              o.Name,
		IdentifierId:      o.IdentifierID,
		Shown:             o.Shown,
		PhoneCallingCodes: o.CallingCodes,
		Add:               o.Add,
		LogoUrl:           o.LogoURL,
	}
	switch o.Way {
	case identity.WayProvider:
		pb.Provider = o.Source
	case identity.WayCompany:
		pb.ConnectionId = o.Source
	}
	return pb
}

// entryRefused makes the refusal of a renewal say that the refresh token was kept and why, in the words the app knows.
// newer is whether it knows those of today. Only this detail says that the token still works, so any other error comes
// back as it is.
func entryRefused(err error, newer bool) error {
	var why *identity.Refusal
	if !errors.As(err, &why) {
		return err
	}
	detail := &identitypb.TenantSelectionRefusedDetails{}
	var shut *session.NotEntered
	switch {
	case errors.As(err, &shut):
		detail.Reason = doorProto(shut.Door)
		if detail.Reason == identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED {
			detail.Steps = stepsProto(shut.Steps)
		}
	case why.Reason == refusal.TenantSelectionNotEnabled:
		detail.Reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_ENABLED
	case why.Reason == refusal.TenantSelectionUnavailable:
		detail.Reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNAVAILABLE
	case why.Reason == refusal.EntryPastRule:
		// What would let them in that way is the company's to change, and nothing they could prove.
		detail.Reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
	default:
		return err
	}
	if !newer {
		detail = olderEntryDetail(detail.Reason, why.Missing)
	}
	// The steps are in the detail already. With what is missing left in the refusal, the edge would work them out again,
	// for a caller who may have no live token.
	return why.Until(nil).With(detail)
}

// doorProto is why a door is closed, as the contract has it.
func doorProto(word string) identitypb.TenantSelectionRefusal {
	switch word {
	case door.NotAMember:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
	case door.MoreProofNeeded:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED
	case door.AddressGone:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ADDRESS_GONE
	case door.Ended:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED
	case door.OtherNetwork:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK
	default:
		return identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_UNSPECIFIED
	}
}

// olderEntryDetail says why a door is closed to an app that knows the first five reasons alone, and no steps.
func olderEntryDetail(reason identitypb.TenantSelectionRefusal, missing identity.Missing) *identitypb.TenantSelectionRefusedDetails {
	switch reason {
	case identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ADDRESS_GONE,
		identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_ENDED:
		reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NOT_A_MEMBER
	case identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_NETWORK:
		reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY
	case identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED:
		if codes, only := onlyPhone(missing); only {
			return &identitypb.TenantSelectionRefusedDetails{
				Reason:            identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_PHONE_VERIFICATION_REQUIRED,
				PhoneCallingCodes: codes,
			}
		}
		reason = identitypb.TenantSelectionRefusal_TENANT_SELECTION_REFUSAL_LOGIN_POLICY
	}
	return &identitypb.TenantSelectionRefusedDetails{Reason: reason}
}

// onlyPhone says whether a proved phone is all that is missing, and which countries it may be of, each once.
func onlyPhone(missing identity.Missing) (callingCodes []string, only bool) {
	if len(missing) != 1 || len(missing[0]) == 0 {
		return nil, false
	}
	for _, need := range missing[0] {
		if need.Way != identity.WayPhoneCode {
			return nil, false
		}
		for _, code := range need.CallingCodes {
			if !slices.Contains(callingCodes, code) {
				callingCodes = append(callingCodes, code)
			}
		}
	}
	return callingCodes, true
}

// listedProto writes one of the caller's sessions.
func listedProto(l session.Listed) *identitypb.Session {
	return &identitypb.Session{
		SessionId:  l.SID,
		DeviceName: l.DeviceName,
		IpAddress:  l.IPAddress,
		UserAgent:  l.UserAgent,
		CreatedAt:  msToTimestamp(l.StartedAtMs),
		LastUsedAt: msToTimestamp(l.LastUsedAtMs),
		ExpiresAt:  msToTimestamp(l.ExpiresAtMs),
		Current:    l.Current,
	}
}
