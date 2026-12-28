package identity

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// The ways in, in the words the tables, the settings and the rules keep. The contract's Way is translated at the edge.
const (
	WayEmailCode     = "email_code"
	WayPhoneCode     = "phone_code"
	WayPassword      = "password"
	WayPasskey       = "passkey"
	WayProvider      = "provider"
	WayCompany       = "company"
	WayAuthenticator = "authenticator"
	WayRecoveryCode  = "recovery_code"
	// WayAnonymous is the one proof of an anonymous account's session: that it began it. It proves who somebody is to
	// nobody, so it opens that account's own space, and no company and no second session.
	WayAnonymous = "anonymous"
	// WayEarlier is the one proof of a session from before proofs were kept. It counts as one step, never as two and
	// never as recent.
	WayEarlier = "earlier"
)

// The kinds of thing that names an account.
const (
	KindEmail    = "email"
	KindPhone    = "phone"
	KindUsername = "username"
	KindProvider = "provider"
	KindCompany  = "company"
)

// The states of an identifier.
const (
	IdentifierUnproved  = "unproved"
	IdentifierActive    = "active"
	IdentifierOffered   = "offered"
	IdentifierSuspended = "suspended"
	IdentifierTakenBack = "taken_back"
)

// TakenWithDomain is why an identifier was taken back, as its row keeps it, where nobody took back this one name: its
// company gave the domain up, the domain became another name of one the account has it on, or the provider or connection
// it came through is no more.
const TakenWithDomain = "domain"

// What an identifier is for.
const (
	ForSignIn   = "sign_in"
	ForRecovery = "recovery"
	// ForName names a non-human identity and nothing more: nothing signs in with it, and no code goes there.
	ForName = "name"
)

// Who suspended a place. What a person did, a directory does not undo.
const (
	SuspendedByPerson    = "person"
	SuspendedByDirectory = "directory"
)

// Who said that the mailboxes on a domain open with this login.
const (
	MailboxesByProduct = "product"
	MailboxesByTenant  = "tenant"
)

// What a proof is for: to sign in, to add to the session its caller has, or to be taken by one call.
const (
	ProofSignIn  = "sign_in"
	ProofSession = "session"
	ProofOneCall = "one_call"
)

// The roles in a company, least first.
const (
	RoleGuest  = "guest"
	RoleMember = "member"
	RoleAdmin  = "admin"
	RoleOwner  = "owner"
)

// The parts of an admin's work. An admin with none named has them all.
const (
	DutyPeople   = "people"
	DutyDomains  = "domains"
	DutySecurity = "security"
	DutyNonHuman = "non_human"
)

// The states of a place in a company.
const (
	PlaceActive    = "active"
	PlacePending   = "pending"
	PlaceInactive  = "inactive"
	PlaceSuspended = "suspended"
	PlacePaused    = "paused"
)

// Why a place is paused (TenantMembership.PausedReason). Restoring opens only the places that were paused for the same
// reason.
const (
	// PausedTakenBack: its company took back the address the place hangs on.
	PausedTakenBack = "address_taken_back"
	// PausedSwitchedOff: the company that controls that address switched it off.
	PausedSwitchedOff = "address_suspended"
	// PausedNotTaken: the company that controls that address no longer lets it be used in other companies.
	PausedNotTaken = "address_not_taken"
	// PausedEnded: the place reached the day it ended.
	PausedEnded = "ended"
)

// How somebody came to a place in a company (NewPlace.Source, TenantMembership.Source).
const (
	// ByDomain: by an address on a domain of the company, which lets those in who have one.
	ByDomain = "domain"
	// ByInvitation: they accepted an invitation.
	ByInvitation = "invited"
	// ByAdding: an admin of the company, or the product's staff, added them, and they were asked nothing.
	ByAdding = "added"
	// ByCreating: they made the company.
	ByCreating = "created"
	// ByDirectory: the company's directory sent them.
	ByDirectory = "directory"
	// BySignIn: they came through the company's own sign-in.
	BySignIn = "sign_in"
)

// The states of an invitation (TenantInvitation.Status).
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
)

// What a session opens (Claims.Opens).
const (
	OpensAccount = "account"
	OpensTenants = "tenants"
)

// purposePickTenant is the purpose of a token that names no company while its session opens companies only.
const purposePickTenant = "pick_tenant"

// OpensCompaniesOnly says that the session behind a token opens companies and not the account's own space. A token for a
// company says it in Opens. One for none says it by its purpose alone.
func (c Claims) OpensCompaniesOnly() bool {
	return c.Opens == OpensTenants || c.Purpose == purposePickTenant
}

// What an account is (Claims.Kind).
const (
	ClaimPerson    = "person"
	ClaimChild     = "child"
	ClaimNonHuman  = "non_human"
	ClaimAnonymous = "anonymous"
)

// How long what a person types may be, in characters. They bound what is kept and drawn, and nobody has a use for more,
// so no project sets them.
const (
	MostHumanName  = 100
	MostTenantName = 100
	// MostReason is for why a call is made (Caller.Reason).
	MostReason = 500
)

// NewID returns a new id: 128 random bits in hex.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails: it ends the process when the system has no randomness
	return hex.EncodeToString(b[:])
}

// NowMs is the time in milliseconds. A service holds it as a field, so a test sets the clock.
func NowMs() int64 { return time.Now().UnixMilli() }
