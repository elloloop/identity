package grant

import (
	"encoding/json"

	"github.com/elloloop/identity/internal/identity"
)

// The addresses of this package's wire, and of its pages.
const (
	AuthorizePath  = "/oauth/authorize"
	TokenPath      = "/oauth/token" //nolint:gosec // G101: a path, not a credential.
	IntrospectPath = "/oauth/introspect"
	RevokePath     = "/oauth/revoke"
	RegisterPath   = "/oauth/register"
	DevicePath     = "/oauth/device_authorization"
	MetadataPath   = "/.well-known/oauth-authorization-server"
	// AskPage is where a person answers a request, and CodePage where they type the code that a program shows.
	AskPage  = "/oauth/consent"
	CodePage = "/oauth/device"
)

// How a client shows who it is, as the standard's token_endpoint_auth_method says it.
const (
	AuthNone   = "none"
	AuthKeys   = "private_key_jwt"
	AuthSecret = "client_secret"
)

// How long things last that nobody sets.
const (
	requestMs     = 10 * 60 * 1000
	tradeMs       = 60 * 1000
	byHandUsualMs = 90 * dayMs
	// toldMs is how long an answer to a service is used again, and what cache_seconds tells it.
	toldMs = 10 * 1000
	// seenEveryMs is how exact the time of the last use is.
	seenEveryMs = 5 * 60 * 1000
	endedKeptMs = 30 * dayMs
	// usedKeptMs is how long a refresh token that was used is still known, so that a copy that turns up ends the grant.
	// One whose answer was taken back is known for as long as its grant is there.
	usedKeptMs = 7 * dayMs
	// lateKeptMs is how long a request stays after it ran out, so that a code that comes late is known for what it is.
	lateKeptMs = dayMs
	// A host that does not answer is asked again after silentAgainMs, and what it said last counts for silentMostMs more.
	silentAgainMs = 5 * 60 * 1000
	silentMostMs  = dayMs
	unusedMs      = dayMs
	idleMs        = 90 * dayMs
	dayMs         = 24 * 60 * 60 * 1000
	pollSeconds   = 5
)

// State says whether a program may act in one place for somebody. The zero value is the one that lets nothing happen.
type State int

// The states. AskedAdmin is AskAdmin for somebody who has asked and waits: only the page tells the two apart.
const (
	Refused State = iota
	AskAdmin
	AskedAdmin
	MoreProof
	Open
)

// known is a program as every question reads it, in whichever way it made itself known. The zero value is a token that
// a person made by hand: it is no program anybody else could name.
type known struct {
	ClientID string
	KnownBy  string
	Name     string
	// Host is what an address proves, and is empty for any other.
	Host string
	// LogoURL, TenantID, ActsAt and SecretHash are an app's. ActsAt is all it may ask for.
	LogoURL      string
	TenantID     string
	ActsAt       []identity.ProgramReach
	SecretHash   string
	RedirectURIs []string
	AuthMethod   string
	Keys         json.RawMessage
	KeysURL      string
	ShowsCodes   bool
}

// service is a resource server with its scopes read.
type service struct {
	ID       string
	Resource string
	Name     string
	Places   string
	NonHuman bool
	Scopes   []identity.ServiceScope
}

// actor is the non-human identity a program is to act as, as it stands in the place.
type actor struct {
	ID   string
	Name string
	// Works says that it is active, is this person's, and has an active place there that has not ended.
	Works bool
	// EndsAtMs is when its place there ends, and 0 is never.
	EndsAtMs int64
	// Networks are the ones it may call from, its own and the company's for such identities. Each list holds.
	Networks [][]string
	// OwnerAway says that the company wants the owners of identities to come in more often than this person did.
	OwnerAway bool
	Role      string
	Duties    []string
}

// Ask is what a program asks for at AuthorizePath or DevicePath, as it was sent.
type Ask struct {
	ResponseType string
	ClientID     string
	RedirectURI  string
	Scope        string
	State        string
	Challenge    string
	Method       string
	Resources    []string
	// Network is where it was asked from.
	Network string
}

// Codes is what a program with no browser is given: the code it shows, and the one it asks again with.
type Codes struct {
	Shown          string
	Poll           string
	Page           string
	ExpiresSeconds int
	EverySeconds   int
}

// Credentials are how a client shows who it is at an address that programs call.
type Credentials struct {
	ClientID string
	Secret   string
	// Assertion is a word it signed itself (private_key_jwt).
	Assertion string
	Network   string
}

// Tokens is what a program gets for a code or a refresh token.
type Tokens struct {
	Access  string
	Seconds int
	Refresh string
	Scopes  []string
}

// Registered is a program that has just registered itself.
type Registered struct {
	ClientID     string
	Name         string
	RedirectURIs []string
	ShowsCodes   bool
	AtMs         int64
}

// ShownProgram is a program as people are shown it.
type ShownProgram struct {
	ClientID string
	Name     string
	KnownBy  string
	Host     string
	Vouched  bool
	LogoURL  string
	TenantID string
}

// ShownScope is a scope in plain words.
type ShownScope struct {
	Scope   string
	Label   string
	Changes bool
}

// ShownService is a service with those of its scopes that matter where it is shown.
type ShownService struct {
	Resource string
	Name     string
	Scopes   []ShownScope
}

// Actor is a non-human identity a program may act as.
type Actor struct {
	UserID string
	Name   string
}

// ShownPlace is one place a program may act in, for the page. TenantID is empty for the person's own space.
type ShownPlace struct {
	TenantID       string
	State          State
	Missing        identity.Missing
	Scopes         []string
	LongestSeconds int64
	Actors         []Actor
}

// Asking is a request as the page shows it. Program is nil for somebody with no place where it could act.
type Asking struct {
	RequestID    string
	Revision     int64
	Program      *ShownProgram
	Service      ShownService
	Places       []ShownPlace
	AnswerHost   string
	ThisComputer bool
	ByCode       bool
	AskedFrom    string
	AskedAtMs    int64
	ExpiresAtMs  int64
}

// Answer is what a person says to a request.
type Answer struct {
	RequestID        string
	ExpectedRevision int64
	Yes              bool
	TenantID         string
	ActsAsUserID     string
	Scopes           []string
	EndsAtMs         int64
}

// ShownGrant is a grant as its person, or somebody who looks after a place, is shown it. ActsAs is nil where it acts as
// the person.
type ShownGrant struct {
	Grant   identity.ProgramGrant
	Program ShownProgram
	Service ShownService
	ActsAs  *Actor
}

// HandMade is what a person asks for when they make a token by hand.
type HandMade struct {
	Name            string
	Resource        string
	Scopes          []string
	TenantID        string
	ActsAsUserID    string
	EndsAtMs        int64
	ClientRequestID string
}

// Offered is what a person may make a token by hand for. ByHand says whether the project lets them.
type Offered struct {
	Services []ShownService
	ByHand   bool
	Days     int
}

// Which names the grants to end: one by its id, those of a program, those of a person, or all in the place.
type Which struct {
	GrantID  string
	ClientID string
	UserID   string
	All      bool
}

// SaidByCompany is what a company's admin says of one program. Word is identity.ProgramAllowed or ProgramRefused, and
// empty to take back what was said.
type SaidByCompany struct {
	TenantID         string
	ClientID         string
	Word             string
	Reach            []identity.ProgramReach
	Note             string
	ExpectedRevision int64
}

// SaidByProject is what the project's staff say of one program. Word is identity.ProgramVouched or ProgramRefused, and
// empty to take back what was said.
type SaidByProject struct {
	ClientID         string
	Word             string
	Name             string
	LogoURL          string
	Reason           string
	ExpectedRevision int64
}

// CompanyProgram is a program as a company sees it. Said is nil where the company said nothing of it, and Waiting is
// how many asked and have no answer, of whom Asks are the newest.
type CompanyProgram struct {
	Program      ShownProgram
	Said         *identity.ProgramWord
	Reach        []identity.ProgramReach
	People       int
	LastUsedAtMs int64
	Asks         []identity.ProgramAsk
	Waiting      int
}

// ProjectProgram is a program as the project's staff see it. CallsItself is its own name, where the staff gave it
// another.
type ProjectProgram struct {
	Program       ShownProgram
	Said          *identity.ProgramWord
	People        int
	Tenants       int
	FirstSeenAtMs int64
	LastUsedAtMs  int64
	CallsItself   string
}

// ServiceSettings are what a service says of itself to the people whose programs want to act there.
type ServiceSettings struct {
	Name     string
	Scopes   []identity.ServiceScope
	Places   string
	NonHuman bool
}

// Worth is what a token is worth to the service that asks. Where it is worth nothing, Active is false and all else is
// empty, whatever the reason: a service learns nothing of a token that is not for it.
//
// Email, EmailVerified and Name are said of a person alone, and never in the token (named). EmailVerified is true
// beside every Email.
type Worth struct {
	Active        bool              `json:"active"`
	Issuer        string            `json:"iss,omitempty"`
	Subject       string            `json:"sub,omitempty"`
	Audience      string            `json:"aud,omitempty"`
	ClientID      string            `json:"client_id,omitempty"`
	ClientName    string            `json:"client_name,omitempty"`
	KnownBy       string            `json:"known_by,omitempty"`
	Act           map[string]string `json:"act,omitempty"`
	Grant         string            `json:"grant,omitempty"`
	Scope         string            `json:"scope,omitempty"`
	Kind          string            `json:"kind,omitempty"`
	Email         string            `json:"email,omitempty"`
	EmailVerified bool              `json:"email_verified,omitempty"`
	Name          string            `json:"name,omitempty"`
	Tenant        string            `json:"tenant,omitempty"`
	TenantRole    string            `json:"tenant_role,omitempty"`
	TenantDuties  []string          `json:"tenant_duties,omitempty"`
	Owner         string            `json:"owner,omitempty"`
	IsMinor       bool              `json:"is_minor,omitempty"`
	MadeByHand    bool              `json:"made_by_hand,omitempty"`
	IssuedAt      int64             `json:"iat,omitempty"`
	ExpiresAt     int64             `json:"exp,omitempty"`
	CacheSeconds  int               `json:"cache_seconds,omitempty"`
}
