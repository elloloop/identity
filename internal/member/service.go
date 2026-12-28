// Package member keeps the places people have in companies: how each begins, what it hangs on, and how it ends.
//
// A place hangs on one identifier, the address its holder belongs by, and that address is all the company is shown.
// When the address goes, the place is paused and not lost: the person comes back by another address, and finds
// everything as it was. A company always keeps one active owner who can sign in.
//
// Two rules keep calls that run at once from crossing. Whoever gives somebody a place, or moves one, locks the account
// first, then the companies in the order of their ids, then the company's rule, then the places. And whoever might
// take an owner away locks the company first, so that the number of its owners cannot change meanwhile.
package member

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Limits is how many invitations go out, and how long one is good for. The host sets them, and a project its own within
// those.
type Limits struct {
	// LastsMs is how long an invitation, and a set-up link, can be used.
	LastsMs int64
	// WindowMs is the time the three limits count over.
	WindowMs int64
	// PerTenant, PerInviter and PerRecipient are how many a company sends, an inviter sends over all companies, and one
	// mailbox gets.
	PerTenant    int
	PerInviter   int
	PerRecipient int
	// AgainMs is how long until the same address can be invited to the same company once more.
	AgainMs int64
}

// Deps is what the Service works with.
type Deps struct {
	DB                 *store.DB
	Memberships        *store.Memberships
	TenantInvitations  *store.TenantInvitations
	MemberRemovals     *store.MemberRemovals
	ProductInvitations *store.UserInvitations

	Accounts  identity.Accounts
	Proofs    identity.Proofs
	Sessions  identity.Sessions
	Ending    identity.Ending
	Rules     identity.Rules
	Waiting   identity.Waiting
	NonHumans identity.NonHumans
	Passes    identity.AppPasswords
	Apps      identity.Apps
	Attached  identity.Attaching
	Events    identity.Events
	Teller    identity.Teller

	Companies Companies
	Domains   Domains
	People    People
	Children  Children
	Passwords Passwords
	Access    Access
	Ages      Ages
	Assurance Assurance
	Verifier  Verifier
	Visits    Visits
	AppLines  AppLines
	Groups    Groups
	Asks      Asks
	Languages Languages
	Proving   Proving
	Reports   Reports
	Relay     Relay
	Owners    Owners
	// Checks counts the addresses a company asks about, and Resets the set-up links that go to one mailbox.
	Checks Limiter
	Resets Limiter
	// Phones counts the times a credential matches numbers in one company.
	Phones Limiter
	// Limits reads the limits of the project of the context, at each invitation.
	Limits func(ctx context.Context) (Limits, error)
	// Projects turns to the project of whoever works in the console, to see which account of the product is their own.
	Projects identity.Projects
	// StandsOver says whether somebody with a role and duties in a company may act on somebody else there.
	StandsOver func(role string, duties []string, otherRole string, otherDuties []string) bool
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service gives, moves, pauses and ends places. It is the only writer of memberships and invitations.
type Service struct {
	d   Deps
	now func() int64
}

var (
	_ identity.Members     = (*Service)(nil)
	_ identity.Invitations = (*Service)(nil)
	_ identity.Leaving     = (*Service)(nil)
)

// New makes the Service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, now: now}
}

// The changes to a place, as the audit list and the logs name them.
const (
	changeJoined    = "joined"
	changeMoved     = "moved"
	changeAsked     = "asked"
	changePaused    = "paused"
	changeRestored  = "restored"
	changeSuspended = "suspended"
	// changeSuspendedToo is a person's suspension of a place that the directory had suspended.
	changeSuspendedToo = "suspended_by_person"
	changeRemoved      = "removed"
	changeLeft         = "left"
	changeClosed       = "account_closed"
	changeEnd          = "end_set"
	changeRole         = "role_changed"
	changeReset        = "reset"
	changeInvited      = "invited"
	changeRevoked      = "invitation_revoked"
)

// Where a place came from.
const (
	sourceDomain  = identity.ByDomain
	sourceInvited = identity.ByInvitation
	sourceAdded   = identity.ByAdding
)

// Why a place is paused.
const (
	pausedTakenBack = identity.PausedTakenBack
	pausedSwitched  = identity.PausedSwitchedOff
	pausedNotTaken  = identity.PausedNotTaken
	pausedEnded     = identity.PausedEnded
)

// Why an app session of somebody in a company ended, as it is kept with the session.
const (
	shutLeft      = "left"
	shutPaused    = "paused"
	shutSuspended = "suspended"
	shutChanged   = "access_changed"
)

// The state of a company that lets nobody in, and of a domain that is the company's.
const (
	companySuspended = "suspended"
	domainVerified   = "verified"
)

// Why an address is taken back, as its identifier keeps it.
const (
	takenRemoved = "removed"
	takenAddress = "address"
)

// invitedByDirectory stands for the inviter where a company's directory invited somebody.
const invitedByDirectory = "directory"

// What an invitation's mail came to.
const (
	MailSent   = "sent"
	MailFailed = "failed"
	MailNone   = "not_configured"
)
