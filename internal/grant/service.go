// Package grant lets programs act for people: a coding agent, an assistant, a script.
//
// A program asks for something at one service of the project. The person signs in with the login they have, sees one page
// that says what it wants, and says yes. That yes is a grant: one person, one program, one service, one place, one list
// of scopes. The program trades it for tokens that the service asks about here. A grant is no session: nothing reads one
// as a session, and no token of a program opens a call of this service.
//
// Whether a program may act is asked in one function, may, and everything calls it: the page, the trade of a code, every
// renewal, every question of a service, a token made by hand, the lists and the sweep. So a change to a rule, a place or
// a word on a program holds at the next question, whoever asks it.
//
// Everybody who locks rows here takes them in one order: the account, the company's rule, the place, the app's client,
// the program or the word on it, the request, the grants by their ids, and the tokens last. The place of a non-human
// identity is locked together with the person's. So an answer, a trade and an ending at the same moment never wait for
// each other in a circle, and the one that comes second sees what the first did.
//
// Nothing here waits for another server while it holds a row: a program's document and its keys are read, and tokens
// signed, before a transaction begins.
package grant

import (
	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// ServicesMost is how many services a project may register.
const ServicesMost = 64

// Limits are the bounds the host sets.
type Limits struct {
	// Services is how many services a project may register.
	Services int
	// Waiting is how many requests from one network may wait for an answer at once.
	Waiting int
	// Unused is how many programs a project keeps that registered themselves and never acted for anybody.
	Unused int
}

// Deps is what the Service works with.
type Deps struct {
	DB         *store.DB
	Programs   *store.Programs
	Words      *store.ProgramWords
	Asks       *store.ProgramAsks
	Requests   *store.ProgramRequests
	Grants     *store.ProgramGrants
	Tokens     *store.ProgramTokens
	Assertions *store.ProgramAssertions
	Services   *store.ResourceServers
	Clients    *store.OIDCClients
	Apps       *store.Apps

	Projects identity.Projects
	Rules    identity.Rules
	Sessions identity.Sessions
	Events   identity.Events
	Teller   identity.Teller
	Looks    identity.Looks

	Visitors      Visitors
	People        People
	NonHumans     NonHumans
	NonHumanDoors NonHumanDoors
	Groups        Groups
	Holds         Holds
	Places        Places
	AppLines      AppLines
	Documents     Documents
	Origins       Origins
	Signer        Signer
	// Network counts what comes from each network: requests, registrations, codes to show and codes typed. Asked counts the
	// renewals of each grant and the wrong credentials of each program, and Typed the codes that each account types.
	Network Limiter
	Asked   Limiter
	Typed   Limiter
	Meters  Meters

	Limits Limits
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service is the programs of a project, the services they act at, and what each may do there for whom.
type Service struct {
	d    Deps
	door door.Door
	// worth is what services were told in the last seconds.
	worth *remembered
	// walks is how far the sweep came in the grants of each project.
	walks *walks
	now   func() int64
}

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		d: d, door: door.New(), now: now,
		worth: &remembered{told: map[string]told{}, over: map[string]int64{}},
		walks: &walks{reached: map[string]string{}},
	}
}

var _ identity.Programs = (*Service)(nil)

// programsOff is the refusal of whatever a program asks where a project takes none.
func programsOff() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ProgramsOff, "No program may act for anybody here.")
}
