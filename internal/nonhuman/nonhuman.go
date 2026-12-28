// Package nonhuman holds the rules of non-human identities: accounts that a program signs in to with a key of its own,
// and never in any other way. Each has one owner, a person or a company.
//
// A person's identity is theirs in every company it was brought into. When the person leaves a company, the identity's
// place there is suspended, and it goes on everywhere else. A company's own is made and kept from inside that company,
// by its owners and by admins with that duty, and never leaves it. It has no one person: what it hangs on is whoever
// first added its key. While that person is switched off or without the duty the key opens nothing, and once they leave
// it is revoked, one the identity rotated to from it included.
//
// An identity's row in users is locked before anything about it changes: its keys, its owner, its networks, its status.
// Signing in and renewing hold the same row shared. So a suspension, a new owner and a revoked key are seen by the very
// next session, whichever came first.
package nonhuman

import (
	"context"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Surface is where a call came in. The same change is asked for by an identity's owner or its company, by the
// project's own admins from the console, and by the server's operators, and each may do something else.
type Surface int16

const (
	// SurfaceOwn is a person's own calls: about theirs, their company's own, or as an admin of the project.
	SurfaceOwn Surface = iota + 1
	// SurfaceProject is the project's console.
	SurfaceProject
	// SurfaceOperator is the server's operators.
	SurfaceOperator
)

// Action is one thing that is done with an identity. The project's setting that lets its console act on people's
// identities lists these words.
type Action string

// The actions. The last three are on no such list: the console adds none to a company and answers no offer, and it may
// always read.
const (
	ActionCreate         Action = "create"
	ActionUpdate         Action = "update"
	ActionDeactivate     Action = "deactivate"
	ActionReactivate     Action = "reactivate"
	ActionDelete         Action = "delete"
	ActionTransfer       Action = "transfer"
	ActionAddKey         Action = "add_key"
	ActionRevokeKey      Action = "revoke_key"
	ActionRevokeSessions Action = "revoke_sessions"
	ActionSetRole        Action = "set_role"
	ActionSetNetworks    Action = "set_allowed_networks"
	ActionSuspendAll     Action = "suspend_all"
	ActionAddToTenant    Action = "add_to_tenant"
	ActionAnswerOffer    Action = "answer_offer"
	ActionRead           Action = "read"
)

// Who may create an identity of their own in a project.
const (
	createAdmins = "admins"
)

// Limits that are the same everywhere, as they protect the service or its records and no project has a reason to
// change them.
const (
	// maxWorkingKeys is the key in use and the one that takes over from it.
	maxWorkingKeys = 2
	maxNetworks    = 32
	// rotateEveryMs is how long an identity waits before it gives itself another key.
	rotateEveryMs = 24 * int64(time.Hour/time.Millisecond)
	// assertionLeadMs is how far a program's clock may run ahead, and one server's behind another's.
	assertionLeadMs = 10 * int64(time.Second/time.Millisecond)
	// minKeyLastsMs is the shortest life of a key somebody adds.
	minKeyLastsMs = int64(time.Hour / time.Millisecond)
	// keepStoppedKeysMs is how long a key that stopped stays on the list.
	keepStoppedKeysMs = 365 * 24 * int64(time.Hour/time.Millisecond)
	// sweepBatch is how many rows one run of a sweep takes of a kind.
	sweepBatch = 500

	pageDefault = 50
	pageMost    = 100

	maxNameRunes      = 200
	maxKeyNameRunes   = 64
	maxReasonRunes    = 256
	maxAvatarBytes    = 2048
	maxRequestIDBytes = 128
	maxUserAgentBytes = 512
)

// Why a key was revoked, as its row keeps it.
const (
	RevokedByHand      = "revoked"
	RevokedCompromised = "compromised"
	RevokedOwner       = "owner_changed"
	// RevokedLeft is a company's own key whose person left the company.
	RevokedLeft = "adder_left"
	// KeyExpired is what a key that ran out reads as. No row says it.
	KeyExpired = "expired"
)

// Why a session of an identity ends, beside the reasons people's sessions end for.
const (
	endKeyStopped      = "key_stopped"
	endSuspended       = "account_suspended"
	endClosed          = "account_closed"
	endElsewhere       = "signed_out_elsewhere"
	endByStaff         = "by_staff"
	endTenantSuspended = "tenant_suspended"
	endExpired         = "expired"
	endIdle            = "idle"
)

// The message about an identity's keys, and what it says of one that was added, by hand or by rotating.
const (
	keyChanged = "non_human_key_changed"
	keyAdded   = "key_added"
)

// Policy is what a project says of its non-human identities.
//
// On is the server's own switch: off, no call here does anything and no key signs in. DormantMs is how long an identity
// may do nothing before it is suspended, and 0 is for ever. OrphanGraceMs is how long one may be without an owner, and 0
// is not at all: the next sweep suspends it. EnrolWithinMs is how recent a sign-in must be to add a key, and
// ConsoleEnrolWithinMs the same in the console.
type Policy struct {
	On                   bool
	WhoMayCreate         string
	MaxPerOwner          int
	KeyLongestMs         int64
	RotationOverlapMs    int64
	SelfRotation         bool
	EnrolWithinMs        int64
	ConsoleEnrolWithinMs int64
	TokenLastsSeconds    int64
	DormantMs            int64
	OrphanGraceMs        int64
	AdminRoles           bool
	// OwnerActions is what the project's console may do with identities that are somebody else's.
	OwnerActions []string
}

// Policies reads the policy of the context's project.
type Policies interface {
	NonHuman(ctx context.Context) (Policy, error)
}

// Limiter says whether one more try fits under a key.
type Limiter interface {
	Allow(key string, now time.Time) bool
}

// Tokens opens the session an identity's token hangs on, and signs the token. An identity gets no refresh token: it
// signs an assertion to renew.
type Tokens interface {
	// Begin writes the row in sessions of a new session of an account, in the transaction of the context, and returns
	// its id. It asks nothing: who may sign in was decided.
	Begin(ctx context.Context, userID string, atMs int64) (sid string, err error)
	// Sign returns an access token of the project for a session, good for lastsSeconds.
	Sign(ctx context.Context, userID, sid string, claims identity.Claims, lastsSeconds int64) (string, error)
	// Limits returns how long a session in a company, or in none, may go without being renewed and how long it may
	// last in all, 0 for no limit.
	Limits(ctx context.Context, tenantID string) (idleMs, longestMs int64, err error)
}

// Places is what is done with places in a company beside identity.Members.
type Places interface {
	// Hold locks a company and then its rule until the transaction ends, in the order everybody takes them, and
	// returns the rule. It refuses a company that is not there or is suspended.
	Hold(ctx context.Context, tenantID string) (identity.TenantRule, error)
	// Stop suspends one place and keeps what it had. Stopping a stopped one changes nothing.
	Stop(ctx context.Context, tenantID, userID string) error
	// Removed says whether the company removed an account and has not let it in again.
	Removed(ctx context.Context, tenantID, userID string) (bool, error)
}

// Deps is what a Service needs. Issuer is the server's own name in tokens: an assertion is addressed to it.
type Deps struct {
	DB         *store.DB
	Accounts   *store.NonHumanAccounts
	Keys       *store.NonHumanKeys
	Sessions   *store.NonHumanSessions
	Assertions *store.NonHumanAssertions
	Receipts   *store.NonHumanReceipts
	Doors      *store.NonHumanDoors

	Events    identity.Events
	Teller    identity.Teller
	Rules     identity.Rules
	Members   identity.Members
	Ending    identity.Ending
	Guardians identity.Guardians

	Places   Places
	Policies Policies
	Limiter  Limiter
	Tokens   Tokens
	Issuer   string
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
}

// Service makes non-human identities, keeps their keys and signs them in. It is the only writer of them.
type Service struct {
	d   Deps
	now func() int64
}

var _ identity.NonHumans = (*Service)(nil)

// New returns the service of d.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, now: now}
}

// Identity is a non-human identity as an answer shows it. EffectiveRole is the role it acts with: a stored role above
// member counts only while the project lets identities hold one. Networks are those it may call from, none for any.
type Identity struct {
	store.NonHumanAccount
	EffectiveRole string
	Networks      []string
}
