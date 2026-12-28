// Package merging makes one account of two that are one person's.
//
// The person signs in to the account that stays and proves, in the same session, that they can open the other one. The
// other one is then retired. What it held moves, so that both companies the person was in still open; what only worked
// for it ends. Nobody else can ask for it: no admin, no staff and no company.
//
// Every table that names an account is moved, ended, dropped or kept as history here, and the test
// TestEveryTableThatNamesAnAccountIsSettled fails for a table that is in none of its lists. A new table that
// names an account is added to its list in the same change.
//
// The transaction locks both accounts and the non-human identities of the one that goes, together in the order of their
// ids, then the proof, then every company the one that goes is in, in the order of theirs, then the places of both.
// Whoever gives an account something locks the account first and refuses one that was merged, so nothing is written to an
// account while it goes, or after.
package merging

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// whyMerged is the reason every session and app session of the account that went ended. It is one of
// identity.EndReasons.
const whyMerged = "account_merged"

// accessChanged is the reason an app session of the survivor ended that no longer opens, or opens with another role.
const accessChanged = "access_changed"

// keysStopped is why the keys of the identities that changed hands stopped, as the contract names it: whoever added
// them no longer answers for the identity.
const keysStopped = "owner_changed"

// Reach says what a session of an account would open, without opening one.
type Reach interface {
	// Would says what is still missing for the person's own space and for a company, with these proofs. heldBy is the
	// company whose ways are all the account has, or empty.
	Would(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error)
}

// Places suspends a place with everything that goes with it.
type Places interface {
	// Stop suspends somebody's place in a company, ends what it opened there and says so to the company. It refuses the
	// last active owner.
	Stop(ctx context.Context, tenantID, userID string) error
}

// Visits ends what a place opened.
type Visits interface {
	// EndPlace ends every open visit made by one place, and says how many.
	EndPlace(ctx context.Context, membershipID string) (int, error)
}

// Children says whether an account is one that a parent manages, and how old its holder is.
type Children interface {
	// Managed says whether an account opens only by what a guardian set up. A grown child with a way of their own is not
	// managed, though the guardian is still on record.
	Managed(ctx context.Context, userID string) (bool, error)
	// Fill puts the age band, and whether they are a minor, on accounts that are about to be shown.
	Fill(ctx context.Context, users ...*identity.User) error
}

// Deps is everything the package works with.
type Deps struct {
	DB             *store.DB
	Merges         *store.Merges
	Users          *store.Users
	Identifiers    *store.Identifiers
	Marks          *store.CredentialsUnderTenant
	Passkeys       *store.Passkeys
	Totp           *store.TotpSecrets
	RecoveryCodes  *store.RecoveryCodes
	ResetTokens    *store.PasswordResetTokens
	Attached       *store.AttachedLogins
	AppPasswords   *store.AppPasswords
	Tenants        *store.Tenants
	Memberships    *store.Memberships
	MemberRemovals *store.MemberRemovals
	Groups         *store.Groups
	// NonHumans moves identities to their new owner. Nobody counts them after a merge: it may carry a person past the
	// project's limit, which stops only the making of another one.
	NonHumans    *store.NonHumanAccounts
	NonHumanKeys *store.NonHumanKeys
	Directory    *store.DirectoryPeople
	AppLines     *store.AppLines
	Languages    *store.AccountLanguages

	Accounts identity.Accounts
	Sessions identity.Sessions
	Ending   identity.Ending
	Apps     identity.Apps
	Rules    identity.Rules
	Events   identity.Events

	Proofs   identity.Proofs
	Reach    Reach
	Places   Places
	Visits   Visits
	Children Children

	// Now is the time in milliseconds. Without it the package reads the server's own clock.
	Now func() int64
	Log *zap.Logger
}

// Service merges accounts. It is identity.Merging.
type Service struct {
	d   Deps
	now func() int64
}

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, now: now}
}
