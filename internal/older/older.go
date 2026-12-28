// Package older answers the calls of apps that do not speak of proofs, and holds what is needed once to fill the
// tables that proofs, names and rules are kept in.
//
// Each older call runs as the newer one that identity.Asks names for it. It begins a proof or finishes one, or changes
// an account's identifiers, through the same functions as the newer call, so there is one rule for both. What is done
// here is only translating: which proof an answer without a proof's id belongs to, and what an app that knows
// nothing of a further step is told.
//
// Nothing here decides whether somebody may sign in. Where the newer call would ask for a step the older app has no
// word for, the older one refuses.
package older

import (
	"context"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Finish is an answer to a proof. Start is set instead of ProofID for a password, which needs no asking first.
// MakeAccount says that an address nobody holds may become an account.
type Finish struct {
	ProofID     string
	Answer      identity.Answer
	MakeAccount bool
	Start       *identity.Start
	PickUserID  string
	// Once refuses the same answer sent again, however soon.
	Once bool
}

// Finished is what an answer led to. One of SignedIn, Next, Unheld and Pick is set, or none where the proof was for a
// session or for one call. Typed is the name the person typed, where the older call had one: a project that keeps only
// digests of addresses can mail a further code to no other. This package fills it, and Proving leaves it empty.
type Finished struct {
	SignedIn *identity.SignedIn
	User     *identity.User
	Next     *Next
	Unheld   *Unheld
	Pick     *Pick
	Typed    string
}

// Next is one more step that is needed before a session opens. ProofID is the proof it follows.
type Next struct {
	ProofID string
	AnyOf   identity.Step
}

// Unheld is a right answer for a name no account holds. HeldFromBefore says that somebody holds the address from
// before the company that controls it came.
type Unheld struct {
	ProofID        string
	HeldFromBefore bool
}

// Pick is a right answer that opens several accounts. Own is the one among them that no company made, or empty.
type Pick struct {
	ProofID string
	Own     string
}

// Proving begins and finishes proofs.
type Proving interface {
	StartProof(ctx context.Context, st identity.Start) (identity.Asked, error)
	FinishProof(ctx context.Context, f Finish) (Finished, error)
}

// Names is what an account is known by.
type Names interface {
	// Typed turns what somebody typed into the name it is kept and looked up by. It refuses what is none.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Kept returns a name in the form the project keeps it in, first under the newest digest key, then under the one
	// from before.
	Kept(ctx context.Context, n identity.Name) ([]identity.Name, error)
	// Of returns every live identifier of an account.
	Of(ctx context.Context, userID string) ([]identity.Identifier, error)
	// User returns an account as its holder sees it, or nil.
	User(ctx context.Context, userID string) (*identity.User, error)
	// HoldUntil returns when an account that was got back may be changed again, or 0.
	HoldUntil(ctx context.Context, userID string) (int64, error)
	// AddIdentifier uses up a proof of the caller's and gives their account the name it proved.
	AddIdentifier(ctx context.Context, proofID, use string, main bool) (identity.Identifier, error)
	// ReplaceIdentifier is AddIdentifier in the place of a name the account has: that one makes room and is taken off.
	// Where it may not be taken off nothing changes.
	ReplaceIdentifier(ctx context.Context, proofID, use string, main bool, goesID string) (identity.Identifier, error)
	// RemoveIdentifier takes a name off the caller's account.
	RemoveIdentifier(ctx context.Context, identifierID string) error
}

// Hosted is the sign-in page this service hosts for a provider. It hands the app one code instead of the provider's.
type Hosted interface {
	// Redeem returns the proof a hosted sign-in began and the provider's answer to it. It refuses a code that is none,
	// that ran out, or that was made for another verifier. It uses nothing up: finishing the proof does.
	Redeem(ctx context.Context, code, verifier string) (proofID string, back identity.Redirect, err error)
}

// Today is what a project has set for the older calls alone.
type Today interface {
	// Assured refuses a call that needs the app's word that a person is there, and came without it. endpoint is the
	// name the project switches it on by.
	Assured(ctx context.Context, endpoint, token string) error
	// CodeTries is how many wrong answers end one proof.
	CodeTries(ctx context.Context) (int32, error)
	// Returns refuses an address to come back to that is not one of the project's.
	Returns(ctx context.Context, returnTo string) error
}

// Deps is what the service is made of.
type Deps struct {
	Log      *zap.Logger
	DB       *store.DB
	Proofs   *store.OlderProofs
	Attempts *store.ProofAttempts
	Steps    *store.UpgradeSteps
	Move     *store.OlderMove
	Proving  Proving
	Names    Names
	Hosted   Hosted
	Today    Today
	Events   identity.Events
	Teller   identity.Teller
	Projects identity.Projects
	Kept     Kept
	Host     Host
	// SharedIssuer says whether an issuer signs answers for many organisations, and by which claim it tells them
	// apart. The claim is empty where it has none.
	SharedIssuer func(issuer string) (claim string, shared bool)
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
}

// Service answers the older calls.
type Service struct {
	Deps
	now func() int64
}

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{Deps: d, now: now}
}
