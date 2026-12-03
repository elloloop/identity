package service

import "context"

// This file defines the redesign's tenant-membership and tenant-invitation
// entities and their store interfaces. Membership is the materialized
// record of a user's relationship to a Tenant (a domain-derived,
// invitation-accepted, or admin-added row); invitations are the pending
// offers that, once accepted, become memberships. Both are per-project,
// postgres-backed, and project-scoped like the other governance stores.

// Membership source — how the row came to exist.
const (
	MembershipSourceDomain  = "domain"  // derived from a verified email domain
	MembershipSourceInvited = "invited" // accepted an invitation
	MembershipSourceAdded   = "added"   // added by a tenant admin
	MembershipSourceCreated = "created" // the user created the tenant (CreateTenant)
)

// Membership / invitation role.
const (
	RoleMember = "member"
	RoleAdmin  = "admin"
	RoleOwner  = "owner"
)

// Membership status.
const (
	MembershipStatusActive   = "active"
	MembershipStatusPending  = "pending"
	MembershipStatusInactive = "inactive"
	// MembershipStatusSuspended is a membership a tenant owner or admin
	// suspended (SuspendTenantMember): it keeps its role and source, and lets
	// its holder do nothing in the tenant until RestoreTenantMember, or an
	// operator's grant, lifts it.
	MembershipStatusSuspended = "suspended"
)

// Invitation status.
const (
	InvitationStatusPending  = "pending"
	InvitationStatusAccepted = "accepted"
	InvitationStatusRevoked  = "revoked"
	InvitationStatusExpired  = "expired"
)

// TenantMembership is a user's materialized relationship to a Tenant within
// a Project. At most one row per (project, tenant, user).
type TenantMembership struct {
	ID        string
	ProjectID string
	TenantID  string
	UserID    string
	Source    string
	Role      string
	// RoleGrantedBy is who gave the membership the role it holds now: the
	// granting account's id, OperatorActorID for the operator, the member's
	// own id for a membership they made themselves, and "" where nobody
	// recorded it (a membership from before the column existed). The reach
	// rule reads it (AuthService.mayExtendReach); a store writes it with every
	// write that sets a role and keeps it when a role is kept.
	RoleGrantedBy string
	Status        string
	CreatedAtMs   int64
	UpdatedAtMs   int64
	// AccountKind is AccountKindManaged when the tenant manages the member's
	// account and AccountKindPersonal otherwise. Only ListTenantMembers sets
	// it; it is "" elsewhere.
	AccountKind string
}

// TenantInvitation is a pending offer to join a Tenant, addressed to an
// email and redeemed by a hashed token. At most one open (pending)
// invitation per (project, tenant, email).
type TenantInvitation struct {
	ID        string
	ProjectID string
	TenantID  string
	TokenHash string
	Email     string
	// InvitedBy is provenance only — intentionally not an FK, so deleting
	// the inviter neither blocks the delete nor rewrites the audit trail.
	InvitedBy    string
	Role         string
	Status       string
	ExpiresAtMs  int64
	AcceptedAtMs int64
	CreatedAtMs  int64
	// TokenOnlyInEmail records that the raw token went into the invitation
	// email and nowhere else: CreateTenantInvitation sets it only where the
	// mailer delivers, as it then hands no token to the inviter. Only such a
	// token proves the invited address, so only it creates an account
	// (SignUpWithTenantInvitation) or learns whether the address has one
	// (GetTenantInvitation). It is false for an invitation stored before it
	// was recorded, whose token may have gone anywhere.
	TokenOnlyInEmail bool
	// UserID is set on a managed account's set-up link: the account it sets
	// up, whose address is Email. "" on an ordinary invitation.
	UserID string
	// DeliveryEmail is where a set-up link was sent; "" on an ordinary
	// invitation, which goes to Email.
	DeliveryEmail string
	// SetupEpoch is the account's setup_epoch the link was issued for; only
	// a link whose epoch is the account's current one sets it up.
	SetupEpoch int64
	// Note is the plain-text line the inviter wrote for the invitee, as
	// normalizeInvitationNote left it: "" when none was given, and always ""
	// on a managed account's set-up link. It is untrusted text, shown only
	// escaped and labelled as the inviter's own words.
	Note string
}

// IsManagedSetup reports whether inv is a managed account's set-up link.
func (inv *TenantInvitation) IsManagedSetup() bool { return inv.UserID != "" }

// UserTenant is a tenant a user may act in: an active membership in a
// claimed tenant, with the role the user holds there and how the membership
// began. A domain-derived one (MembershipSourceDomain) counts only while the
// account's email is verified and on a domain the tenant has verified: see
// UserTenantReader.
type UserTenant struct {
	TenantID string
	Name     string
	Role     string
	Source   string
}

// TenantRole is a role a user holds in a tenant, whatever the status of the
// membership or of the tenant: a suspended, pending or ended membership, and
// a tenant that is suspended or latent, still hold it, and a restore, a
// verified domain or the tenant's return brings it back.
type TenantRole struct {
	TenantID string
	Role     string
	// RoleGrantedBy is TenantMembership.RoleGrantedBy.
	RoleGrantedBy string
}

// UserTenantReader reads the tenants a user may act in. The first two methods apply
// the same rule, so the tenant a refresh may select is exactly one
// ListMyTenants shows: an active membership in a claimed tenant of the
// project, where one that came from the email's domain
// (MembershipSourceDomain) counts only when emailDomain is a domain the
// tenant has verified. emailDomain is the domain of the account's email
// under FoldEmail, as users.email_domain holds it, once that email is
// verified, and "" while it is not, which no domain matches.
type UserTenantReader interface {
	// ListActiveTenantsForUser returns the user's tenants in a project,
	// ordered by name, then id.
	ListActiveTenantsForUser(ctx context.Context, projectID, userID, emailDomain string) ([]*UserTenant, error)
	// GetActiveTenantForUser returns one of them, or (nil, nil) when the
	// tenant is not one the user may act in.
	GetActiveTenantForUser(ctx context.Context, projectID, tenantID, userID, emailDomain string) (*UserTenant, error)
	// ListTenantRolesForUser returns every role the user holds in a tenant of
	// the project, ordered by tenant id: one per membership, whatever its
	// status or its tenant's, and a domain membership whether or not its
	// domain is verified. It answers what the user could hold again, where the
	// two methods above answer what they may act on now.
	ListTenantRolesForUser(ctx context.Context, projectID, userID string) ([]*TenantRole, error)
}

// Restorer is who lifts a suspension through
// MembershipStore.RestoreMembership: an owner or admin of the tenant
// (RestoredByMember), whose membership the store checks where it writes, or
// an operator (RestoredByOperator), whom nothing checks. The zero Restorer
// is neither, and the store refuses it like a member who may not restore, so
// a caller that does not say who restores fails closed.
type Restorer struct {
	userID   string
	operator bool
}

// RestoredByMember is a restore by userID, who must hold an active owner or
// admin membership of the tenant when the restore is written.
func RestoredByMember(userID string) Restorer { return Restorer{userID: userID} }

// RestoredByOperator is an operator's restore: no owner or admin, so
// nobody's membership is checked.
func RestoredByOperator() Restorer { return Restorer{operator: true} }

// UserID is the owner or admin restoring, or "" for an operator or the zero
// Restorer.
func (r Restorer) UserID() string { return r.userID }

// IsOperator reports whether an operator restores, whom nothing checks.
func (r Restorer) IsOperator() bool { return r.operator }

// NamesNobody reports whether r is the zero Restorer, neither a member nor
// an operator, which the store refuses before it reads anything.
func (r Restorer) NamesNobody() bool { return !r.operator && r.userID == "" }

// MemberRoleChange is an owner's or admin's change of a member's role,
// written by MembershipStore.SetMemberRole.
type MemberRoleChange struct {
	ProjectID string
	TenantID  string
	UserID    string
	// Role is the role the member is to hold: RoleAdmin or RoleMember.
	Role string
	// By is the owner or admin making the change, who must hold an active
	// owner or admin membership of the tenant when it is written.
	By string
	// EmailDomain is the member's verified email domain
	// (verifiedEmailDomain), "" while the email is unverified: a membership
	// through the email's domain is one only while the tenant has verified
	// that domain, as UserTenantReader counts it.
	EmailDomain string
	// MayBeAdmin reports whether the member's account may be made an admin.
	// The zero value refuses every promotion, so a caller that does not say
	// fails closed.
	MayBeAdmin bool
}

// TenantMemberPhoneMatcher finds a tenant's members by their phone number,
// given only its hash.
type TenantMemberPhoneMatcher interface {
	// MatchTenantMemberPhones returns, in ascending order, the ids of the
	// members of tenantID in projectID whose verified phone number's SHA-256
	// (of its E.164 text) is one of phoneHashes. A member is one who may act
	// in the tenant, the UserTenantReader rule, whose account is an active
	// human's: neither anonymous nor a non-human identity. An account whose
	// number is unverified, or that has none, never matches. ErrNotFound when
	// the project holds no such tenant.
	MatchTenantMemberPhones(ctx context.Context, projectID, tenantID string, phoneHashes [][]byte) ([]string, error)
}

// MembershipStore persists TenantMemberships within a Project. Reads that
// miss return (nil, nil).
type MembershipStore interface {
	UserTenantReader
	TenantMemberPhoneMatcher

	// UpsertMembership inserts or, on a (project, tenant, user) conflict,
	// updates source/role/status in place (keeping id + created_at_ms). A
	// source other than MembershipSourceDomain also deletes the user's
	// removal record (see RemoveMembership). It writes m.Status whatever the
	// row held, so it lifts a suspension, and m.RoleGrantedBy with the role.
	// Returns the surviving row id.
	UpsertMembership(ctx context.Context, m *TenantMembership) (string, error)
	// GrantMembership makes m.UserID an active member of m.TenantID at
	// m.Role, unless they already hold an active membership there at m.Role
	// or a higher one (owner, then admin, then member), whose role is then
	// kept with the provenance it had; a role it writes takes m.RoleGrantedBy.
	// It never lowers a role, so it cannot demote an owner. A kept
	// membership whose source is MembershipSourceDomain takes m.Source, so a
	// grant, an accepted invitation say, lifts the verified-email rule that
	// source carries; any other source is left unchanged. Returns the
	// surviving membership, and whether this call changed it: false when the
	// membership already held the role, or a higher one, from a source the
	// grant keeps. The decision is made where the write is, so of two
	// concurrent grants of the same membership one at most reports a change.
	// A source other than MembershipSourceDomain also deletes the user's
	// removal record (see RemoveMembership), ordered against a removal. A
	// suspended membership is ErrMemberSuspended and is left as it is: only
	// RestoreMembership, or an operator's UpsertMembership, lifts a
	// suspension.
	GrantMembership(ctx context.Context, m *TenantMembership) (granted *TenantMembership, changed bool, err error)
	// GrantInvitedMembership is GrantMembership for userID accepting inv: an
	// active membership at inv.Role from MembershipSourceInvited, written
	// only while inv's inviter still stands (InviterAccountStands), holds an
	// active membership of the tenant, and rule admits that membership's role,
	// otherwise ErrInviterMayNoLongerInvite and nothing changes. The inviter's
	// account and membership are read where the grant is written and held
	// until it commits, so a deactivation, a demotion or a removal either waits
	// for the grant or is seen by it.
	GrantInvitedMembership(ctx context.Context, inv *TenantInvitation, userID string, rule TenantInviterRule) (granted *TenantMembership, changed bool, err error)
	// GetMembership returns the membership for (project, tenant, user), or
	// (nil, nil).
	GetMembership(ctx context.Context, projectID, tenantID, userID string) (*TenantMembership, error)
	// ListMembershipsForUser returns every membership a user holds across
	// the tenants of a project — the set the auth middleware checks.
	ListMembershipsForUser(ctx context.Context, projectID, userID string) ([]*TenantMembership, error)
	// ListMembershipsForTenant returns every membership in a tenant.
	ListMembershipsForTenant(ctx context.Context, projectID, tenantID string) ([]*TenantMembership, error)
	// RemoveMembership deletes the membership for (project, tenant, user),
	// unless it is the tenant's last active owner (ErrLastOwner): the check
	// and the delete are one step, so no concurrent removal or transfer
	// leaves the tenant without an owner. In the same step it records the
	// removal, which keeps the user from joining the tenant through their
	// email's domain (JoinByDomain) until a membership from another source
	// lets them back in, and revokes the user's pending managed-account
	// set-up links, so no old link brings them back. Returns the membership as
	// it stood when removed; an unknown row is a no-op that returns (nil, nil)
	// and records nothing.
	RemoveMembership(ctx context.Context, projectID, tenantID, userID string) (*TenantMembership, error)
	// JoinByDomain makes userID an active member of the tenant through
	// their email's domain, the verified domain domainID: role member,
	// source MembershipSourceDomain, never lowering a role held, the role
	// granted by userID themselves. It writes
	// only while that domain is verified on the tenant and allows joining,
	// the tenant is claimed, and the user has no removal record there, all
	// decided where the write is, so a concurrent SetDomainAllowJoin, status
	// change or removal is ordered against it. Returns (nil, false, nil)
	// when the domain or the tenant does not let the user join,
	// ErrRemovedFromTenant while a removal stands, the membership and
	// false when the user already holds an active one, and the membership
	// and true when this call wrote it. A suspended membership is
	// ErrMemberSuspended.
	JoinByDomain(ctx context.Context, projectID, tenantID, userID, domainID string) (joined *TenantMembership, changed bool, err error)
	// AddMember makes userID an active member of the tenant, role member and
	// source MembershipSourceAdded, the role granted by grantedBy
	// (TenantMembership.RoleGrantedBy). A user who holds
	// an active membership already, of any role and source, keeps it
	// unchanged, so the addition never lowers a role or changes a source; a
	// membership that has ended (inactive or pending) becomes an active
	// member one. It refuses a suspended membership with ErrMemberSuspended
	// and a user with a removal record with ErrRemovedFromTenant, and does
	// not clear the record. Both are decided under the membership's lock
	// where the write is, so a concurrent removal or suspension is ordered
	// against it. Returns the membership as it stands, and whether this call
	// wrote it.
	AddMember(ctx context.Context, projectID, tenantID, userID, grantedBy string) (m *TenantMembership, added bool, err error)
	// IsRemoved reports whether userID has a removal record in the tenant:
	// an owner or admin removed them, and no membership from another source
	// has let them back in since.
	IsRemoved(ctx context.Context, projectID, tenantID, userID string) (bool, error)
	// TransferOwnership makes toUserID an owner of the tenant and fromUserID,
	// an owner, an admin, in one transaction holding both memberships, so a
	// concurrent change to either is seen before anything is written. It
	// refuses with ErrPermissionDenied when fromUserID is not an active owner,
	// with ErrNotFound when toUserID is not an active member and with
	// ErrIneligibleTenantOwner when toUserID's account, read under its lock,
	// may not own a tenant (RequireEligibleTenantOwner): an account in the
	// middle of a reset is invited, not active. The new owner's pending set-up
	// links issued by anyone below an owner are revoked in the same
	// transaction. A
	// membership toUserID holds through the email's domain takes source
	// MembershipSourceAdded, as GrantMembership gives it, so the ownership
	// does not end when the email leaves the domain. Both roles are recorded
	// as granted by fromUserID. Returns both memberships
	// as they now stand.
	TransferOwnership(ctx context.Context, projectID, tenantID, fromUserID, toUserID string) (from, to *TenantMembership, err error)
	// SuspendMembership sets the active membership for (project, tenant,
	// user) to MembershipStatusSuspended, keeping its role and source, unless
	// it is the tenant's last active owner (ErrLastOwner): the check and the
	// write are one step, ordered against a removal, a transfer or another
	// suspension. Returns the membership as it now stands, and whether this
	// call suspended it; a suspended membership is returned unchanged. Any
	// other status, or no membership, is ErrNotFound.
	SuspendMembership(ctx context.Context, projectID, tenantID, userID string) (m *TenantMembership, changed bool, err error)
	// RestoreMembership lifts the suspension of the membership for (project,
	// tenant, user), keeping its role and source. It becomes active, except
	// one with source MembershipSourceDomain whose holder's email is not, at
	// that moment, on a domain the tenant has verified: that one becomes
	// inactive. The email is read where the write is, so a change of email
	// cannot slip between them. by is who restores it (Restorer): an owner's
	// or admin's membership is checked where the write is, so unless it is
	// an active owner or admin one when the restore lands, it is
	// ErrPermissionDenied and nothing changes. Returns the membership as it
	// now stands, and whether this call lifted a suspension; an active
	// membership is returned unchanged. Any other status, or no membership,
	// is ErrNotFound.
	RestoreMembership(ctx context.Context, projectID, tenantID, userID string, by Restorer) (m *TenantMembership, changed bool, err error)
	// SetMemberRole makes change.UserID's membership of the tenant hold
	// change.Role, keeping its status, so a suspended member stays
	// suspended. It decides where it writes, holding the tenant's active
	// owner and admin memberships with the member's and change.By's:
	// change.By must hold an active owner or admin one
	// (ErrPermissionDenied); the member must be active or suspended, and one
	// through the email's domain on a domain the tenant has verified
	// (ErrNotFound); an owner's role is not set (ErrMemberIsOwner); a
	// promotion needs change.MayBeAdmin (ErrIneligibleTenantAdmin); and the
	// tenant keeps an active owner or admin (ErrLastTenantGovernor). A
	// membership through the email's domain made an admin takes source
	// MembershipSourceAdded, as TransferOwnership gives an owner. A role it
	// changes is recorded as granted by change.By. Returns the
	// membership as it now stands and the role it held before, which is
	// m.Role when nothing changed.
	SetMemberRole(ctx context.Context, change MemberRoleChange) (m *TenantMembership, previousRole string, err error)
}

// InvitationStore persists TenantInvitations within a Project. Reads that
// miss return (nil, nil).
type InvitationStore interface {
	// CreateInvitation atomically enforces one-open-invite: in a single
	// transaction it revokes any existing pending invitation for the same
	// (project, tenant, lower(email)) and inserts the new one, with
	// inv.TokenOnlyInEmail as given. A blank id is generated and written
	// back. Returns the new invitation id. An address with a pending managed
	// set-up link in the tenant is ErrManagedByThisTenant, and nothing is
	// revoked.
	//
	// limits bounds how many invitations the tenant, the inviter and the
	// recipient account for; the checks and the insert run serialised per
	// tenant, inviter and recipient, so concurrent creates cannot both pass
	// a limit only one of them fits under.
	CreateInvitation(ctx context.Context, inv *TenantInvitation, limits InvitationLimits) (string, error)
	// SetInvitationStatus transitions an invitation's status and, when
	// accepting, stamps accepted_at_ms (0 defaults to now on accept).
	// Unknown ids are a no-op.
	SetInvitationStatus(ctx context.Context, projectID, invitationID, status string, acceptedAtMs int64) error
	// RevokeInvitation makes tenantID's pending invitation invitationID
	// revoked, deciding where it writes, so it never overwrites an
	// invitation accepted meanwhile and of two concurrent revokes one alone
	// reports a change. Returns the invitation as it now stands, and whether
	// this call revoked it: a revoked or expired invitation is returned
	// unchanged. An accepted invitation is ErrInvitationUsed, and an id that
	// is not one of the tenant's ordinary invitations is ErrNotFound: a
	// managed account's set-up link is revoked by
	// ManagedSetupStore.RevokeManagedSetup, never here.
	RevokeInvitation(ctx context.Context, projectID, tenantID, invitationID string) (inv *TenantInvitation, changed bool, err error)
	// ListInvitationsForTenant returns every invitation in a tenant,
	// newest first.
	ListInvitationsForTenant(ctx context.Context, projectID, tenantID string) ([]*TenantInvitation, error)
	OpenInvitationReader
}

// OpenInvitationReader reads the invitations sign-up consults: the one a
// token names, and the open invitation that lets an invite-only project
// create an account for an address.
type OpenInvitationReader interface {
	// GetInvitationByTokenHash resolves an invitation by its hashed token
	// within a project, or (nil, nil).
	GetInvitationByTokenHash(ctx context.Context, projectID, tokenHash string) (*TenantInvitation, error)
	// OpenInvitationForEmail returns the newest invitation in the project
	// still pending at nowMs (unexpired as AcceptTenantInvitation reads it),
	// addressed to email (canonical form), in a tenant that can still take
	// members (claimed or latent) and was not created through self-service
	// CreateTenant (its CreatedBy is empty), from an inviter who is still an
	// active owner or admin of that tenant, or (nil, nil). A managed
	// account's set-up link (IsManagedSetup) is never open: it admits no
	// sign-up or acceptance by email.
	OpenInvitationForEmail(ctx context.Context, projectID, email string, nowMs int64) (*TenantInvitation, error)
	// OpenInvitationForToken returns the invitation in the project whose
	// hashed token is tokenHash when it is open as OpenInvitationForEmail
	// counts one open, or (nil, nil).
	OpenInvitationForToken(ctx context.Context, projectID, tokenHash string, nowMs int64) (*TenantInvitation, error)
}

// InvitationLimits bounds how many invitations InvitationStore.CreateInvitation
// lets one tenant, one inviter and one recipient account for. Each invitation
// is an email from the deployment's sender, so the limits keep a tenant admin
// from using it to mail arbitrary addresses without end — however many
// tenants they create to spread the sending over.
type InvitationLimits struct {
	// MaxPerTenant and WindowStartMs cap the tenant's invitations: the create
	// is refused with ErrInvitationLimited when the tenant already has
	// MaxPerTenant invitations, whatever their status, created at or after
	// WindowStartMs. MaxPerTenant must be positive.
	MaxPerTenant  int
	WindowStartMs int64
	// ResendCooldownStartMs is the per-recipient cooldown: the create is
	// refused with ErrInvitationResendTooSoon when the tenant already
	// invited the same address at or after it.
	ResendCooldownStartMs int64
	// MaxPerInviter caps the invitations the inviter (InvitedBy) sent from
	// every tenant of the project at or after WindowStartMs: past it the
	// create is refused with ErrInviterLimited.
	MaxPerInviter int
	// MaxPerRecipient caps the invitations the tenant sent the address at or
	// after WindowStartMs: past it the create is refused with
	// ErrInvitationRecipientLimited. Each tenant has its own count, so one
	// tenant reaching it never stops another inviting the address.
	MaxPerRecipient int
	// A store applies none of the three limits above that is zero. The
	// MembershipService never passes zero: a deployment cannot switch these
	// limits off, as 0 in their GATEWAY_* settings selects the default.
}

// TenantAutoFormStore is the transactional auto-formation primitive: it
// turns "a user signed up with a company email domain" into the governance
// rows that represent it, atomically and idempotently.
type TenantAutoFormStore interface {
	// EnsureTenantForDomain records a domain-derived membership for userID
	// in the tenant that verified the domain or, when none has, in the
	// latent tenant auto-formation made for it, creating that tenant and its
	// email Domain on the domain's first signup. A registration nobody has
	// verified is never joined, so registering a domain captures none of
	// its signups. Concurrent signers on one domain converge on one tenant:
	// the choice and the creation run serialised in one transaction, so no
	// orphan tenant is left. Returns the resolved tenant id.
	//
	// The caller must only invoke this for a non-public domain (see
	// config.IsPublicEmailDomain); the store does not re-check.
	EnsureTenantForDomain(ctx context.Context, projectID, domain, userID string) (string, error)
}
