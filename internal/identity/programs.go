package identity

import (
	"context"
	"encoding/json"
)

// A program is a client that acts for a person, such as a coding agent, an assistant or a script. A service is a
// resource server of the project: it takes the tokens, and says which scopes it has. A grant is one yes: one person,
// one program, one service, one place, one list of scopes. A request is what a program asked for, before the person
// answered.
//
// A grant is no session, and nothing reads one as a session. No token of a program opens a call of this service.

// How a program is known: Program.KnownBy, and the words of ProgramSettings.KnownBy. One known by its address proved
// that its host says so. One that registered itself proved nothing. An app is a client that the project's staff or a
// company's admins registered: what it may ask for is App.ActsAt, and it has no row in programs.
const (
	ProgramByAddress      = "address"
	ProgramByRegistration = "registration"
	ProgramByApp          = "app"
)

// Which programs a company takes: ProgramRule.Allowed. Known are those by address and apps. Listed are those the company
// allowed by name.
const (
	ProgramsAny    = "any"
	ProgramsKnown  = "known"
	ProgramsListed = "listed"
	ProgramsNobody = "nobody"
)

// What is said of one program: ProgramWord.Word. The project's staff vouch for one, or refuse it for everybody. A company
// allows one, or refuses it for its people. "refused" beats every rule, whoever says it.
const (
	ProgramAllowed = "allowed"
	ProgramRefused = "refused"
	ProgramVouched = "vouched"
)

// Where a service may be used: ResourceServer.Places.
const (
	PlacesBoth     = "both"
	PlacesOwnSpace = "own_space"
	PlacesTenants  = "tenants"
)

// What a grant's token is for: ProgramToken.Kind.
const (
	ProgramRefresh = "refresh"
	ProgramByHand  = "by_hand"
)

// What a client id, a token made by hand and a refresh token begin with, so that each is told from the others, and by
// whoever finds one where it should not be. A client id that begins with none of them is an app's, or an address.
const (
	RegisteredProgramPrefix = "reg_"
	ProgramTokenPrefix      = "prog_"
	ProgramRefreshPrefix    = "progr_"
)

// ProgramAnswerYes and ProgramAnswerNo are what the person said to a request: ProgramRequest.Answer. It is empty until
// they did.
const (
	ProgramAnswerYes = "yes"
	ProgramAnswerNo  = "no"
)

// ProgramEndReasons are the reasons a grant may end for, beside EndReasons, which end every session of a person and
// with them the grants. ended_by_person: the person ended it. ended_by_company and ended_by_project: its admins, or the
// project's staff, did. ended_by_program: it gave its token back. program_refused: the company or the project refused
// the program. shut_out: the rule, the settings or what is left of the scopes no longer let it act. unused: nobody used
// it for as long as the project says. code_reused: the code it was made with was traded a second time. service_removed
// and app_removed: the service, or the app that the program is, is gone.
var ProgramEndReasons = []string{
	"ended_by_person", "ended_by_company", "ended_by_project", "ended_by_program", "program_refused", "shut_out", "unused",
	"code_reused", "service_removed", "app_removed",
}

// ProgramSettings is what a project says of programs: ways.programs.
//
// On lets programs act for people of this project at all, and is off until the project's owner turns it on. KnownBy are
// the ways a program may make itself known in: all three at the start, and an empty list takes none. RegisteredWeb lets
// one that registered itself have its answer at a web address. Off, its answer goes only to the computer the person
// sits at, so that nobody sends somebody a link that hands their account to a stranger's site. Codes lets a program
// with no browser show a code that the person types here, and TokensByHand lets people make a token by hand.
//
// TokenSeconds is how long an access token is good: 300, from 60 to 600. LongestDays is how long a grant may last, and
// 0 is until somebody ends it. UnusedDays is after how many days without use one ends: 90. ByHandDays is the longest a
// token made by hand may be good: 365. MostGrants is how many live grants one person may have: 100.
// RegistrationsAnHour is how many programs may register from one network within an hour: 20.
type ProgramSettings struct {
	On                  bool     `json:"on"`
	KnownBy             []string `json:"known_by"`
	RegisteredWeb       bool     `json:"registered_web"`
	Codes               bool     `json:"codes"`
	TokensByHand        bool     `json:"tokens_by_hand"`
	TokenSeconds        int      `json:"token_seconds"`
	LongestDays         int      `json:"longest_days"`
	UnusedDays          int      `json:"unused_days"`
	ByHandDays          int      `json:"by_hand_days"`
	MostGrants          int      `json:"most_grants"`
	RegistrationsAnHour int      `json:"registrations_an_hour"`
}

// ProgramRule is what a company says of programs that act for its people. It is kept as TenantRule.Programs and read
// with door.Programs, which gives each field that was never said its start value.
//
// ChangesAllowed lets programs have scopes that change something: off, they only read. LongestSeconds is how long a yes
// lasts at most, and 0 is until somebody ends it. AnyNetwork lets programs call from networks the rule does not name
// for people. NonHumanAllowed lets a program act as a non-human identity of the person. GroupIDs are the company's
// groups whose members may use programs. A list that is not empty and names only groups that are gone lets nobody.
type ProgramRule struct {
	Allowed             string   `json:"allowed"`
	ChangesAllowed      bool     `json:"changes_allowed"`
	LongestSeconds      int64    `json:"longest_seconds"`
	TokensByHandAllowed bool     `json:"tokens_by_hand_allowed"`
	CodesAllowed        bool     `json:"codes_allowed"`
	AnyNetwork          bool     `json:"any_network"`
	NonHumanAllowed     bool     `json:"non_human_allowed"`
	GuestsAllowed       bool     `json:"guests_allowed"`
	GroupIDs            []string `json:"group_ids"`
}

// ProgramReach is a service and the most a program may have there: App.ActsAt and ProgramWord.Reach are lists of it. No
// scopes are all the service has.
type ProgramReach struct {
	Resource string   `json:"resource"`
	Scopes   []string `json:"scopes,omitempty"`
}

// ServiceScope is one thing a program may be allowed at a service: ResourceServer.Scopes is a list of it. Labels say it
// in plain words by language, and the project's first language is always there. Changes says it changes something, and
// ByDefault that a program which names no scope gets it.
type ServiceScope struct {
	Scope     string            `json:"scope"`
	Labels    map[string]string `json:"labels"`
	Changes   bool              `json:"changes,omitempty"`
	ByDefault bool              `json:"by_default,omitempty"`
}

// ResourceServer is a service of the project that takes tokens, and asks here what each is worth.
//
// Resource is the address that names it, byte for byte, and is never changed. Name and Scopes are what people read on
// the page. One with no scopes takes no program. Places says where it may be used, and NonHuman that a program may act
// there as a non-human identity of the person.
//
// Table: project_resource_servers
type ResourceServer struct {
	ProjectID     string          `db:"project_id"`
	ID            string          `db:"id"`
	Resource      string          `db:"resource"`
	SecretSHA256  []byte          `db:"secret_sha256"`
	CreatedAtMs   int64           `db:"created_at_ms"`
	SecretSetAtMs int64           `db:"secret_set_at_ms"`
	Name          string          `db:"name"`
	Scopes        json.RawMessage `db:"scopes"`
	Places        string          `db:"places"`
	NonHuman      bool            `db:"non_human"`
	Revision      int64           `db:"revision"`
	UpdatedBy     string          `db:"updated_by"`
	UpdatedAtMs   int64           `db:"updated_at_ms"`
}

// Program is a program that is known by its address or that registered itself, with what it said of itself last.
//
// Name is its own word, and is never shown without Host, which is what an address proves and is empty for one that
// registered itself. Keys are the keys it signs with, or KeysURL is where they are read, on the same host. ShowsCodes
// says it may ask with a code that is typed on another screen.
//
// Its document is read again after GoodUntilMs. SilentSinceMs is since when its host has not answered: what was read
// last counts for a day more, so that a host which is down for an hour ends nobody's work. FirstSeenFrom is the network
// that it was first asked for or registered from.
//
// Table: programs
type Program struct {
	ProjectID     string          `db:"project_id"`
	ClientID      string          `db:"client_id"`
	KnownBy       string          `db:"known_by"`
	Name          string          `db:"name"`
	Host          string          `db:"host"`
	RedirectURIs  []string        `db:"redirect_uris"`
	AuthMethod    string          `db:"auth_method"`
	Keys          json.RawMessage `db:"keys"`
	KeysURL       string          `db:"keys_url"`
	ShowsCodes    bool            `db:"shows_codes"`
	ReadAtMs      int64           `db:"read_at_ms"`
	GoodUntilMs   int64           `db:"good_until_ms"`
	SilentSinceMs int64           `db:"silent_since_ms"`
	FirstSeenAtMs int64           `db:"first_seen_at_ms"`
	FirstSeenFrom string          `db:"first_seen_from"`
	LastUsedAtMs  int64           `db:"last_used_at_ms"`
}

// ProgramWord is what the project's staff (no TenantID) or a company say of one program. ClientID may name a program
// that was never seen here, and an app too. Reach is what a company leaves one it allows, as a list of ProgramReach: an
// empty list leaves it all. Name and LogoURL are what the staff show for one they vouch for, in place of its own word.
//
// Table: program_words
type ProgramWord struct {
	ProjectID string          `db:"project_id"`
	TenantID  string          `db:"tenant_id"`
	ClientID  string          `db:"client_id"`
	Word      string          `db:"word"`
	Reach     json.RawMessage `db:"reach"`
	Name      string          `db:"name"`
	LogoURL   string          `db:"logo_url"`
	Note      string          `db:"note"`
	Revision  int64           `db:"revision"`
	SetBy     string          `db:"set_by"`
	SetAtMs   int64           `db:"set_at_ms"`
}

// ProgramAsk is one person who asked that a company allow a program. It goes when the company says its word.
//
// Table: program_asks
type ProgramAsk struct {
	ProjectID string `db:"project_id"`
	TenantID  string `db:"tenant_id"`
	ClientID  string `db:"client_id"`
	UserID    string `db:"user_id"`
	Note      string `db:"note"`
	AskedAtMs int64  `db:"asked_at_ms"`
}

// ProgramRequest is what a program asked for, and what the person said to it.
//
// It was asked with a redirect address and a challenge, or, by a program with no browser, with a code that it shows and
// another that it asks again with. It is good for ten minutes. UserID is who opened it first while signed in, and from
// then on nobody else sees it. Given, TenantID, ActsAsUserID, EndsAtMs and Proofs are the answer: Proofs are the
// session's at that moment, copied as session_proofs has them. TradeSHA256 is the digest of the code that is traded for
// the grant, good for a minute and once.
//
// Table: program_requests
type ProgramRequest struct {
	ID           string          `db:"id"`
	ProjectID    string          `db:"project_id"`
	ClientID     string          `db:"client_id"`
	Resource     string          `db:"resource"`
	Scopes       []string        `db:"scopes"`
	RedirectURI  string          `db:"redirect_uri"`
	State        string          `db:"state"`
	Challenge    string          `db:"challenge"`
	ShownSHA256  []byte          `db:"shown_sha256"`
	PollSHA256   []byte          `db:"poll_sha256"`
	PollSeconds  int32           `db:"poll_seconds"`
	PolledAtMs   int64           `db:"polled_at_ms"`
	AskedFrom    string          `db:"asked_from"`
	AskedAtMs    int64           `db:"asked_at_ms"`
	ExpiresAtMs  int64           `db:"expires_at_ms"`
	UserID       string          `db:"user_id"`
	Answer       string          `db:"answer"`
	TenantID     string          `db:"tenant_id"`
	ActsAsUserID string          `db:"acts_as_user_id"`
	Given        []string        `db:"given"`
	EndsAtMs     int64           `db:"ends_at_ms"`
	Proofs       json.RawMessage `db:"proofs"`
	AnsweredFrom string          `db:"answered_from"`
	AnsweredAtMs int64           `db:"answered_at_ms"`
	TradeSHA256  []byte          `db:"trade_sha256"`
	TradedAtMs   int64           `db:"traded_at_ms"`
	GrantID      string          `db:"grant_id"`
	Revision     int64           `db:"revision"`
}

// ProgramGrant is one yes, while it lasts and for thirty days after.
//
// TenantID is the company it may act in, and is empty for the person's own space. ActsAsUserID is the non-human identity
// it acts as, and is empty where it acts as the person. ClientID is the program, and is empty for a token the person
// made by hand, which has the Name they gave it. Proofs are what the person had proved when they said yes, as
// session_proofs has them: every use asks the door again with those proofs, as of MadeAtMs, under today's rule and
// today's place. MadeFrom is the network they said yes from. ClientRequestID makes a repeated CreateProgramToken find
// the first one's grant.
//
// EndsAtMs is 0 where it lasts until somebody ends it. EndedWhy is one of EndReasons or ProgramEndReasons.
//
// Table: program_grants
type ProgramGrant struct {
	ID              string          `db:"id"`
	ProjectID       string          `db:"project_id"`
	UserID          string          `db:"user_id"`
	TenantID        string          `db:"tenant_id"`
	ActsAsUserID    string          `db:"acts_as_user_id"`
	ClientID        string          `db:"client_id"`
	Name            string          `db:"name"`
	Resource        string          `db:"resource"`
	Scopes          []string        `db:"scopes"`
	ByCode          bool            `db:"by_code"`
	Proofs          json.RawMessage `db:"proofs"`
	MadeAtMs        int64           `db:"made_at_ms"`
	MadeFrom        string          `db:"made_from"`
	ClientRequestID string          `db:"client_request_id"`
	LastUsedAtMs    int64           `db:"last_used_at_ms"`
	EndsAtMs        int64           `db:"ends_at_ms"`
	EndedAtMs       int64           `db:"ended_at_ms"`
	EndedWhy        string          `db:"ended_why"`
	EndedBy         string          `db:"ended_by"`
}

// ProgramToken is the digest of a refresh token or of a token made by hand. An access token is kept nowhere.
//
// A refresh token is good once. UsedAtMs is when it was traded first. Within Times.ReplaySeconds of that it is traded
// again, for a refresh token of its own, as two processes of one program may use the same one at the same moment.
// Later it is a copy in somebody else's hands, and ends the grant, unless nothing that was given out for it was ever
// used: then its answer was lost. Where Times.ReplaySeconds is 0 it is always a copy.
//
// IssuedFor is the digest of the refresh token it was given out for, and empty for the first of its grant. Nil is a
// token made by hand, or one from a release that keeps no such record. RetiredAtMs is when it was taken back unused, as
// the answer that carried it was lost. Nil is never.
//
// Table: program_tokens
type ProgramToken struct {
	SHA256      []byte `db:"sha256"`
	ProjectID   string `db:"project_id"`
	GrantID     string `db:"grant_id"`
	Kind        string `db:"kind"`
	MadeAtMs    int64  `db:"made_at_ms"`
	UsedAtMs    int64  `db:"used_at_ms"`
	ExpiresAtMs int64  `db:"expires_at_ms"`
	IssuedFor   []byte `db:"issued_for"`
	RetiredAtMs *int64 `db:"retired_at_ms"`
}

// ProgramAssertion is a signed word a program proved itself with, kept until it runs out so that it serves once.
//
// Table: program_assertions
type ProgramAssertion struct {
	ProjectID   string `db:"project_id"`
	ClientID    string `db:"client_id"`
	JTISHA256   []byte `db:"jti_sha256"`
	ExpiresAtMs int64  `db:"expires_at_ms"`
}

// Programs is what the rest of this service asks of the area of programs.
//
// End, Recheck, Unproved and Joined are asked by nobody under this name: whoever starts the service joins them with Apps
// and Ending, so that whatever ends an app session or takes a proof away ends the grants too, in the same transaction.
type Programs interface {
	// End ends the live grants that a change takes away, inside the transaction of that change, and says how many. A
	// Which with a SID ends none: people sign out of one browser and expect their agent to go on. One that names a whole
	// company with rule_changed ends none either: every use reads today's rule, and the sweep ends what it shuts out.
	// One that names an account ends those that act as that account too. why is one of EndReasons or ProgramEndReasons.
	End(ctx context.Context, which Which, why string) (int, error)
	// Recheck asks again for every live grant of one person whether it may still act, inside the transaction of a
	// change to their place, their role or their groups, and ends those that may not. One that only needs a proof
	// again goes on, and answers nothing until it is there.
	Recheck(ctx context.Context, projectID, userID, why string) (int, error)
	// Unproved takes the proofs made with ways that are gone out of the grants that keep them, and ends those that no
	// longer open their place. ids are as for Ending.Unproved.
	Unproved(ctx context.Context, projectID string, ids []string, end End) (int, error)
	// Joined has the proofs that grants keep of one identifier count as made with another, as Ending.Joined does for
	// sessions.
	Joined(ctx context.Context, projectID, goesID, staysID string) error
}
