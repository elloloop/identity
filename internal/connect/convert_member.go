package connect

import (
	"cmp"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/store"
)

// memberProto is a place as the company's admins and its holder see it. Who gave the role, and which rows the
// addresses are, is not in it.
func memberProto(m store.Member) *identitypb.TenantMembership {
	place := &identitypb.TenantMembership{
		Id:           m.ID,
		TenantId:     m.TenantID,
		UserId:       m.UserID,
		Source:       m.Source,
		Role:         m.Role,
		Status:       m.Status,
		CreatedAt:    msToTimestamp(m.CreatedAtMs),
		UpdatedAt:    msToTimestamp(m.UpdatedAtMs),
		AccountKind:  identitypb.AccountKind_ACCOUNT_KIND_PERSONAL,
		Through:      m.Through,
		AskedThrough: m.AskedThrough,
		EndsAt:       msToTimestamp(m.EndsAtMs),
		PausedReason: m.PausedReason,
	}
	if m.ManagedByTenant != "" {
		place.AccountKind = identitypb.AccountKind_ACCOUNT_KIND_MANAGED
	}
	if m.Role == identity.RoleAdmin {
		place.Duties = m.Duties
	}
	if m.Status == identity.PlaceSuspended {
		// One that was suspended before the word was kept counts as a person's, as the directory lifts only its own.
		place.SuspendedBy = cmp.Or(m.SuspendedBy, identity.SuspendedByPerson)
	}
	return place
}

// invitationProto is an invitation as the company's admins see it. One that sets up an account the company made names
// that account, and where its link was sent, which is nowhere for a code that was handed over.
func invitationProto(inv identity.TenantInvitation) *identitypb.TenantInvitation {
	shown := &identitypb.TenantInvitation{
		Id:         inv.ID,
		TenantId:   inv.TenantID,
		Email:      inv.Email,
		InvitedBy:  inv.InvitedBy,
		Role:       inv.Role,
		Status:     inv.Status,
		ExpiresAt:  msToTimestamp(inv.ExpiresAtMs),
		AcceptedAt: msToTimestamp(inv.AcceptedAtMs),
		CreatedAt:  msToTimestamp(inv.CreatedAtMs),
		Note:       inv.Note,
	}
	// That of a child who was brought in names the child too, and has no address: there was nothing to set up.
	if inv.IsManagedSetup() && inv.Email != "" {
		shown.IsManagedSetup = true
		shown.Email = inv.DeliveryEmail
		shown.AccountAddress = inv.Email
		shown.UserId = inv.UserID
	}
	return shown
}

// shownInvitationProto is an invitation as its page shows it.
func shownInvitationProto(s member.Shown, look identity.Look) *identitypb.GetTenantInvitationResponse {
	return &identitypb.GetTenantInvitationResponse{
		TenantId:       s.TenantID,
		TenantName:     s.TenantName,
		InviterName:    s.InviterName,
		InviterEmail:   s.InviterAddress,
		Email:          s.Address,
		Role:           s.Role,
		ExpiresAtMs:    s.ExpiresAtMs,
		Status:         s.Status,
		AccountExists:  s.AccountExists,
		IsManagedSetup: s.IsSetUp,
		AccountAddress: s.AccountAddress,
		DisplayName:    s.DisplayName,
		Note:           s.Note,
		Look:           lookOut(look),
	}
}

// invitedUserProto is an account that waits, as the owners of its project see it in the console. email is the address
// it was invited by, which nobody has proved yet.
func invitedUserProto(u identity.User, email string) *identitypb.ProjectUser {
	shown := &identitypb.ProjectUser{
		UserId: u.ID,
		Email:  email,
		Name:   u.Name,
		Role:   u.Role,
		Status: userStatusToProto(u.Status),
	}
	if !u.CreatedAt.IsZero() {
		shown.CreatedAt = msToTimestamp(u.CreatedAt.UnixMilli())
	}
	return shown
}

// mailStatusProto says what an invitation's mail came to. A call that was sent again sends none, and says nothing of
// it.
func mailStatusProto(mail string) identitypb.EmailSendStatus {
	switch mail {
	case member.MailSent:
		return identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT
	case member.MailFailed:
		return identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED
	case member.MailNone:
		return identitypb.EmailSendStatus_EMAIL_SEND_STATUS_NOT_CONFIGURED
	default:
		return identitypb.EmailSendStatus_EMAIL_SEND_STATUS_UNSPECIFIED
	}
}

// nameStatusProto says what a name is to the company that asked.
func nameStatusProto(status string) identitypb.ManagedAddressStatus {
	switch status {
	case member.NameFree:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_FREE
	case member.NameOurs:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_MANAGED_BY_THIS_TENANT
	case member.NameUnavailable:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_ADDRESS_UNAVAILABLE
	case member.NameUnverified:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_DOMAIN_UNVERIFIED
	case member.NameInvalid:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_INVALID
	default:
		return identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_UNSPECIFIED
	}
}
