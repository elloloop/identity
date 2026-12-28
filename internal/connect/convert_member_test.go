package connect

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/store"
)

// memberCallsPlace is the place of an account in a company, as the store lists it.
func memberCallsPlace(role, status string) store.Member {
	return store.Member{
		TenantMembership: identity.TenantMembership{
			ID: "the place", ProjectID: "the project", TenantID: "acme", UserID: "alice", IdentifierID: "the address of alice",
			Source: identity.ByInvitation, Role: role, Status: status, RoleGrantedBy: "cora", CreatedAtMs: 1000, UpdatedAtMs: 2500,
		},
		Through: "alice@acme.example",
	}
}

// memberCallsPlaceOut is what memberCallsPlace is in an answer.
func memberCallsPlaceOut(role, status string) *identitypb.TenantMembership {
	var suspendedBy string
	if status == identity.PlaceSuspended {
		suspendedBy = identity.SuspendedByPerson
	}
	return &identitypb.TenantMembership{
		SuspendedBy: suspendedBy,
		Id:          "the place", TenantId: "acme", UserId: "alice", Source: identity.ByInvitation, Role: role, Status: status,
		CreatedAt: &timestamppb.Timestamp{Seconds: 1}, UpdatedAt: &timestamppb.Timestamp{Seconds: 2, Nanos: 500_000_000},
		AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL, Through: "alice@acme.example",
	}
}

func TestMemberProto(t *testing.T) {
	t.Parallel()
	guest := memberCallsPlace(identity.RoleGuest, identity.PlaceActive)
	guest.EndsAtMs = 9000
	guestOut := memberCallsPlaceOut(identity.RoleGuest, identity.PlaceActive)
	guestOut.EndsAt = &timestamppb.Timestamp{Seconds: 9}

	paused := memberCallsPlace(identity.RoleMember, identity.PlacePaused)
	paused.PausedReason, paused.AskedThrough, paused.AskedIdentifierID = identity.PausedTakenBack, "alice@example.com", "another of alice"
	pausedOut := memberCallsPlaceOut(identity.RoleMember, identity.PlacePaused)
	pausedOut.PausedReason, pausedOut.AskedThrough = identity.PausedTakenBack, "alice@example.com"

	made := memberCallsPlace(identity.RoleMember, identity.PlacePending)
	made.ManagedByTenant = "acme"
	madeOut := memberCallsPlaceOut(identity.RoleMember, identity.PlacePending)
	madeOut.AccountKind = identitypb.AccountKind_ACCOUNT_KIND_MANAGED

	admin := memberCallsPlace(identity.RoleAdmin, identity.PlaceActive)
	admin.Duties = []string{identity.DutyPeople, identity.DutyDomains}
	adminOut := memberCallsPlaceOut(identity.RoleAdmin, identity.PlaceActive)
	adminOut.Duties = []string{identity.DutyPeople, identity.DutyDomains}

	// The duties of somebody who was an admin say nothing of them any more.
	lowered := admin
	lowered.Role = identity.RoleMember

	suspended := func(by string) store.Member {
		place := memberCallsPlace(identity.RoleMember, identity.PlaceSuspended)
		place.SuspendedBy = by
		return place
	}
	suspendedOut := func(by string) *identitypb.TenantMembership {
		place := memberCallsPlaceOut(identity.RoleMember, identity.PlaceSuspended)
		place.SuspendedBy = by
		return place
	}

	unlisted := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	unlisted.Through = ""
	unlistedOut := memberCallsPlaceOut(identity.RoleMember, identity.PlaceActive)
	unlistedOut.Through = ""

	for name, c := range map[string]struct {
		member store.Member
		want   *identitypb.TenantMembership
	}{
		"an owner": {
			memberCallsPlace(identity.RoleOwner, identity.PlaceActive), memberCallsPlaceOut(identity.RoleOwner, identity.PlaceActive),
		},
		"a guest with an end":            {guest, guestOut},
		"paused, and asked to come back": {paused, pausedOut},
		"an account the company made":    {made, madeOut},
		"an admin with two duties":       {admin, adminOut},
		"suspended by a person": {
			suspended(identity.SuspendedByPerson), suspendedOut(identity.SuspendedByPerson),
		},
		"suspended by the directory": {
			suspended(identity.SuspendedByDirectory), suspendedOut(identity.SuspendedByDirectory),
		},
		"suspended before it was kept by whom": {suspended(""), suspendedOut(identity.SuspendedByPerson)},
		"no admin any more":                    {lowered, memberCallsPlaceOut(identity.RoleMember, identity.PlaceActive)},
		"the project lists no addresses":       {unlisted, unlistedOut},
		"no place, and no moment in 1970":      {store.Member{}, &identitypb.TenantMembership{AccountKind: identitypb.AccountKind_ACCOUNT_KIND_PERSONAL}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, memberProto(c.member))
		})
	}

	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[store.Member]()
		filled.Role, filled.Status = identity.RoleAdmin, identity.PlaceSuspended
		callsAllSet(t, memberProto(filled), "last_entered_at") // Only the list says when somebody last came in.
		// What is left out is whose project it is, who gave the role, which rows the addresses are, what kind of account
		// a non-human identity has, from when an end was counted, and when its holder was told of it.
		callsAllArrive(t, filled, func(m store.Member) proto.Message { return memberProto(m) },
			"ProjectID", "IdentifierID", "AskedIdentifierID", "RoleGrantedBy", "EndCountsFromMs", "EndsToldAtMs", "AccountKind")
	})
}

// memberCallsInvitation is an open invitation, as the store has it.
func memberCallsInvitation() identity.TenantInvitation {
	return identity.TenantInvitation{
		ID: "the invitation", ProjectID: "the project", TenantID: "acme", TokenHash: "the digest", Email: "bob@example.com",
		InvitedBy: "alice", Role: identity.RoleMember, Status: identity.InvitationPending, ExpiresAtMs: 9000, CreatedAtMs: 1000,
		TokenOnlyInEmail: true, Language: "hi",
	}
}

// memberCallsInvitationOut is what memberCallsInvitation is in an answer.
func memberCallsInvitationOut() *identitypb.TenantInvitation {
	return &identitypb.TenantInvitation{
		Id: "the invitation", TenantId: "acme", Email: "bob@example.com", InvitedBy: "alice", Role: identity.RoleMember,
		Status: identity.InvitationPending, ExpiresAt: &timestamppb.Timestamp{Seconds: 9}, CreatedAt: &timestamppb.Timestamp{Seconds: 1},
	}
}

// memberCallsSetUp is an invitation that sets up an account the company made.
func memberCallsSetUp() identity.TenantInvitation {
	inv := memberCallsInvitation()
	inv.Email, inv.UserID, inv.SetupEpoch, inv.DeliveryEmail = "bob@acme.example", "bob", 3, "bob@example.com"
	return inv
}

// memberCallsSetUpOut is what memberCallsSetUp is in an answer.
func memberCallsSetUpOut() *identitypb.TenantInvitation {
	inv := memberCallsInvitationOut()
	inv.IsManagedSetup, inv.AccountAddress, inv.UserId = true, "bob@acme.example", "bob"
	return inv
}

func TestInvitationProto(t *testing.T) {
	t.Parallel()
	accepted := memberCallsInvitation()
	accepted.Status, accepted.AcceptedAtMs = identity.InvitationAccepted, 5000
	acceptedOut := memberCallsInvitationOut()
	acceptedOut.Status, acceptedOut.AcceptedAt = identity.InvitationAccepted, &timestamppb.Timestamp{Seconds: 5}

	handed := memberCallsSetUp()
	handed.DeliveryEmail, handed.HandedOver, handed.TokenOnlyInEmail, handed.WrongCodes = "", true, false, 2
	handedOut := memberCallsSetUpOut()
	handedOut.Email = ""

	child := memberCallsInvitation()
	child.Email, child.UserID, child.TokenOnlyInEmail, child.Language = "", "dan", false, ""
	child.Status, child.AcceptedAtMs = identity.InvitationAccepted, 1000
	childOut := memberCallsInvitationOut()
	childOut.Email, childOut.Status, childOut.AcceptedAt = "", identity.InvitationAccepted, &timestamppb.Timestamp{Seconds: 1}

	noted := memberCallsInvitation()
	noted.Note = "See you on Monday"
	notedOut := memberCallsInvitationOut()
	notedOut.Note = "See you on Monday"

	for name, c := range map[string]struct {
		inv  identity.TenantInvitation
		want *identitypb.TenantInvitation
	}{
		"open":                              {memberCallsInvitation(), memberCallsInvitationOut()},
		"accepted":                          {accepted, acceptedOut},
		"a set-up link names where it went": {memberCallsSetUp(), memberCallsSetUpOut()},
		"a code that was handed over":       {handed, handedOut},
		"a child who was brought in":        {child, childOut},
		"a note":                            {noted, notedOut},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, invitationProto(c.inv))
		})
	}

	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[identity.TenantInvitation]()
		callsAllSet(t, invitationProto(filled))
		callsAllArrive(t, filled, func(inv identity.TenantInvitation) proto.Message { return invitationProto(inv) },
			"ProjectID", "TokenHash", "TokenOnlyInEmail", "SetupEpoch", "EndsAtMs", "Language", "HandedOver", "WrongCodes")
	})
}

func TestShownInvitationProto(t *testing.T) {
	t.Parallel()
	look := identity.Look{Name: "Example", Languages: []string{"en"}, Tenant: &identity.ShownTenant{TenantID: "acme", Name: "Acme"}}

	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[member.Shown]()
		callsAllSet(t, shownInvitationProto(filled, look))
		callsAllArrive(t, filled, func(s member.Shown) proto.Message { return shownInvitationProto(s, look) })
	})
	t.Run("an invitation", func(t *testing.T) {
		t.Parallel()
		callsSame(t, &identitypb.GetTenantInvitationResponse{
			TenantId: "acme", TenantName: "Acme", InviterName: "Alice", InviterEmail: "alice@acme.example", Email: "bob@example.com",
			Role: identity.RoleGuest, ExpiresAtMs: 9000, Status: identity.InvitationPending, AccountExists: true, Note: "See you",
			Look: lookOut(look),
		}, shownInvitationProto(member.Shown{
			TenantID: "acme", TenantName: "Acme", InviterName: "Alice", InviterAddress: "alice@acme.example",
			Address: "bob@example.com", Role: identity.RoleGuest, ExpiresAtMs: 9000, Status: identity.InvitationPending,
			AccountExists: true, Note: "See you",
		}, look))
	})
	t.Run("a set-up link", func(t *testing.T) {
		t.Parallel()
		callsSame(t, &identitypb.GetTenantInvitationResponse{
			TenantId: "acme", TenantName: "Acme", Role: identity.RoleMember, Status: identity.InvitationPending, IsManagedSetup: true,
			AccountAddress: "bob@acme.example", DisplayName: "Bob", Look: lookOut(look),
		}, shownInvitationProto(member.Shown{
			TenantID: "acme", TenantName: "Acme", Role: identity.RoleMember, Status: identity.InvitationPending, IsSetUp: true,
			AccountAddress: "bob@acme.example", DisplayName: "Bob",
		}, look))
	})
	t.Run("the look is that of the page", func(t *testing.T) {
		t.Parallel()
		alone := shownInvitationProto(member.Shown{}, identity.Look{Name: "Example"})
		callsSame(t, &identitypb.Look{Name: "Example"}, alone.GetLook())
		callsSame(t, lookOut(look), shownInvitationProto(member.Shown{}, look).GetLook())
	})
}

func TestInvitedUserProto(t *testing.T) {
	t.Parallel()
	const address = "bob@example.com"
	at := time.UnixMilli(1500)
	for name, c := range map[string]struct {
		user identity.User
		want *identitypb.ProjectUser
	}{
		"a member who has not signed in yet": {
			identity.User{ID: "bob", Name: "Bob", Role: identity.RoleMember, Status: identity.StatusInvited, CreatedAt: at},
			&identitypb.ProjectUser{
				UserId: "bob", Email: address, Name: "Bob", Role: identity.RoleMember, Status: identitypb.UserStatus_USER_STATUS_INVITED,
				CreatedAt: &timestamppb.Timestamp{Seconds: 1, Nanos: 500_000_000},
			},
		},
		"no name": {
			identity.User{ID: "bob", Role: identity.RoleGuest, Status: identity.StatusInvited, CreatedAt: at},
			&identitypb.ProjectUser{
				UserId: "bob", Email: address, Role: identity.RoleGuest, Status: identitypb.UserStatus_USER_STATUS_INVITED,
				CreatedAt: &timestamppb.Timestamp{Seconds: 1, Nanos: 500_000_000},
			},
		},
		"nothing says when it was made": {
			identity.User{ID: "bob", Status: identity.StatusInvited},
			&identitypb.ProjectUser{UserId: "bob", Email: address, Status: identitypb.UserStatus_USER_STATUS_INVITED},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			callsSame(t, c.want, invitedUserProto(c.user, address))
		})
	}
}

func TestMailStatusProto(t *testing.T) {
	t.Parallel()
	for mail, want := range map[string]identitypb.EmailSendStatus{
		member.MailSent:   identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT,
		member.MailFailed: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED,
		member.MailNone:   identitypb.EmailSendStatus_EMAIL_SEND_STATUS_NOT_CONFIGURED,
		"":                identitypb.EmailSendStatus_EMAIL_SEND_STATUS_UNSPECIFIED,
		"on its way":      identitypb.EmailSendStatus_EMAIL_SEND_STATUS_UNSPECIFIED,
	} {
		assert.Equal(t, want, mailStatusProto(mail), "%q", mail)
	}
}

func TestNameStatusProto(t *testing.T) {
	t.Parallel()
	for status, want := range map[string]identitypb.ManagedAddressStatus{
		member.NameFree:        identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_FREE,
		member.NameOurs:        identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_MANAGED_BY_THIS_TENANT,
		member.NameUnavailable: identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_ADDRESS_UNAVAILABLE,
		member.NameUnverified:  identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_DOMAIN_UNVERIFIED,
		member.NameInvalid:     identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_INVALID,
		"":                     identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_UNSPECIFIED,
		"taken":                identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_UNSPECIFIED,
	} {
		assert.Equal(t, want, nameStatusProto(status), "%q", status)
	}
}
