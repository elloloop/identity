// Package session keeps who is signed in, what each session opens, and how it ends.
//
// A session collects proofs. Which doors it opens is never kept: it is worked out from the proofs, the account and the
// rule each time a token is made, by internal/door, on one read of the database. An access token is for one company, or
// for the person's own space, and lasts minutes, so whatever changes reaches everybody at their next renewal.
//
// Four things hold everywhere here. A refusal for want of proof leaves the refresh token as it is. A session ends in one
// place (end.go), with a reason. A token is signed after the rows it speaks of are written or decided. And a session that
// was opened by a way that only gets an account back changes nothing until its hold is over.
package session

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// The reasons this package ends sessions for itself. Each is one of identity.EndReasons.
const (
	whySignedOut           = "signed_out"
	whySignedOutElsewhere  = "signed_out_elsewhere"
	whySignedOutEverywhere = "signed_out_everywhere"
	whyExpired             = "expired"
	whyRenewalReused       = "renewal_reused"
	whyWaysChanged         = "ways_changed"
	whyAccountClosed       = "account_closed"
	whyAccountMerged       = "account_merged"
	whyAccountSuspended    = "account_suspended"
	whyAccessChanged       = "access_changed"
	whyWayUnknown          = "way_unknown"
)

// The types of the lines this package writes to the audit list.
const (
	auditSignedIn   = "login_success"
	auditNotIn      = "login_failure"
	auditRecovered  = "recovery_email_sign_in"
	auditEntered    = "entered"
	auditRefused    = "refused"
	auditPastRule   = "break_glass"
	auditEnded      = "session_ended"
	auditQRApproved = "qr_login_approved"
	auditQRRejected = "qr_login_rejected"
)

// What the apps part is told of why somebody's app sessions ended.
const (
	appsSignedOut = "signed_out"
	appsSession   = "session_ended"
	appsVisits    = "visits_ended"
)

// recoveryUsed is the message that tells a person's own addresses that their account was got back.
const recoveryUsed = "recovery_used"

// Signer signs access tokens. The key may be kept by another service, so a call may wait on the network.
type Signer interface {
	SignAccessToken(ctx context.Context, claims jwt.Claims, expiry time.Duration) (string, error)
}

// Cache is what each replica remembers of sessions that are live.
type Cache interface {
	// Invalidate makes the next call of a session read it again.
	Invalidate(sid string)
}

// Gate is one thing the project, the host or the law asks of an account before it may be signed in to, such as an age
// or an identity check. One that refuses leaves the session and its refresh token as they are.
type Gate interface {
	// Enter refuses an account that does not meet it now. The refusal carries what the page needs to go on, such as a
	// ticket to give a date of birth with, made from what n says was proved.
	Enter(ctx context.Context, u *identity.User, n identity.NewSession) error
}

// Access is the project's own word on who may be in it: its mode and its lists.
type Access interface {
	// SignIn refuses a name the project keeps out. An empty name is an account that has none.
	SignIn(ctx context.Context, n identity.Name) error
}

// People is what the accounts part does for a session beside identity.Accounts. What writes joins the transaction.
type People interface {
	// User returns an account as its holder sees it, or nil.
	User(ctx context.Context, userID string) (*identity.User, error)
	// Seen keeps when an account was last active, and with signIn when it last signed in.
	Seen(ctx context.Context, userID string, signIn bool, atMs int64) error
	// Stay calls off the closing a person asked for, as they came back.
	Stay(ctx context.Context, userID string) error
	// PhoneUsed says that a number of the person's own opened their own space, so it is quiet no more.
	PhoneUsed(ctx context.Context, identifierID string, atMs int64) error
	// Recovered begins the time in which an account that was got back through a recovery address changes nothing, and
	// returns when that is over, or 0 where the project has no such time. One that runs is not begun again.
	Recovered(ctx context.Context, identifierID string) (untilMs int64, err error)
	// CheckPassword refuses a wrong password, and counts it against the account. has is false for an account without
	// one, and then nothing was checked.
	CheckPassword(ctx context.Context, userID, password string) (has bool, err error)
}

// PublicMail says which domains are public mail providers', where an address is always the person's own. It takes an
// address as well, and asks the domain of it.
type PublicMail interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Settings is how the project of the context keeps sessions, as the host and the project set it.
type Settings struct {
	// OwnTokenSeconds is how long an access token for the person's own space lasts, RenewSeconds how long a refresh
	// token may go unused, and QRSeconds how long a QR sign-in waits.
	OwnTokenSeconds int64
	RenewSeconds    int64
	QRSeconds       int64
	// Issuer and Audience are what every token of this server says. With ProjectAudience it names the project as well.
	Issuer          string
	Audience        string
	ProjectAudience bool
	// DefaultTenantID is what a token that is for no company says in its tenant claim.
	DefaultTenantID string
	// TenantTokens lets a renewal pick a company.
	TenantTokens bool
	// ProvedAddress asks that an account has a proved address or number before it is signed in to.
	ProvedAddress bool
	// AppBase is where the project's app is, for the link in a QR code. Empty: it has no such page.
	AppBase string
}

// Deps is what the Service works with.
type Deps struct {
	DB       *store.DB
	Sessions *store.Sessions
	Renewals *store.RefreshTokens
	Proofs   *store.SessionProofs
	Visits   *store.TenantVisits
	Handoffs *store.QRLogins
	Visitors *store.Visitors
	Places   *store.Memberships
	Rules    *store.TenantRules
	// Looks says how a company is shown: its name, its domain, and its mark where the project still takes that one.
	Looks identity.Looks
	// NonHumans is only read: what is kept beside a session of a non-human identity is written by the part that opens
	// those.
	NonHumans *store.NonHumanSessions

	Attached identity.Attaching
	Events   identity.Events
	Teller   identity.Teller
	Apps     identity.Apps

	People     People
	Access     Access
	Ages       identity.Ages
	Guardians  identity.Guardians
	PublicMail PublicMail
	Signer     Signer
	Cache      Cache
	// Gates are asked in this order, and the first that refuses is the answer.
	Gates []Gate
	// Settings reads how the project of the context keeps sessions.
	Settings func(ctx context.Context) (Settings, error)
	// StandsOver says whether somebody with a role and duties in a company may act on somebody else there.
	StandsOver func(role string, duties []string, otherRole string, otherDuties []string) bool
	// Now is the clock, in milliseconds: the one every part of the server reads.
	Now func() int64
	Log *zap.Logger
}

// Service opens sessions, renews them, says what they open and ends them. It is the only writer of them.
type Service struct {
	d     Deps
	door  door.Door
	noted noted
	now   func() int64
}

// New returns the service. Without a clock it reads the server's own.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, door: door.New(), noted: noted{seen: map[string]int64{}}, now: now}
}

var (
	_ identity.Sessions = (*Service)(nil)
	_ identity.Offers   = (*Service)(nil)
	_ identity.Ending   = (*Service)(nil)
)
