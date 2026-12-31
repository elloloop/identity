// Package directory takes what a company's own directory says of its people: who joined, who changed and who left.
//
// A directory such as Okta or Microsoft Entra calls over SCIM 2.0 with the token of its company. It speaks for that
// company and nobody else: it gives and ends places there, and says who holds the addresses on the domains the company
// verified. It never makes an account a person made into the company's, never renames one, and never learns that one
// exists. A project may have a directory of its own as well, which changes only the accounts it made.
//
// What a directory said of somebody is kept as one row, and every answer it gets is read from that row. So it hears
// its own words back, and what it says twice changes nothing.
package directory

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Names turns an address somebody typed into the name the project keeps for it.
type Names interface {
	// Typed reads what was typed as a name of one kind: an address in the form sign-in compares, under the domain an
	// alias stands for. It is the plain address also where the project keeps only digests: Values has the forms that are
	// kept, and whoever is handed the name asks for them. It refuses what is none.
	Typed(ctx context.Context, kind, typed string) (identity.Name, error)
	// Values are the forms the project may have kept a name in: its value, and its digest under each key that lives.
	Values(ctx context.Context, n identity.Name) ([]string, error)
}

// Users reads accounts. *store.Users is one.
type Users interface {
	// Get returns an account, or nil when it is gone.
	Get(ctx context.Context, userID string) (*identity.User, error)
}

// Keeper is what a directory asks of the accounts it, or its company, made.
type Keeper interface {
	// Rename writes what the account shows of the person.
	Rename(ctx context.Context, userID string, p identity.Profile) error
	// Outside keeps the id a project's directory knows the account by. Empty takes it off.
	Outside(ctx context.Context, userID, externalID string) error
	// Replace gives the account another address in place of one it has, with the same use, and makes it the main one
	// where that was. The ways to sign in stay, and the address before is free.
	Replace(ctx context.Context, userID, identifierID string, n identity.Name) (identity.Identifier, error)
	// SwitchOff takes the whole account out of use and ends its sessions. SwitchOn undoes that and nothing else: an
	// account that waits for a parent, for its deletion or to be set up stays as it is.
	SwitchOff(ctx context.Context, userID, by string) error
	SwitchOn(ctx context.Context, userID, by string) error
}

// Places reads one place in a company. *store.Memberships is one.
type Places interface {
	// Get returns the place of an account in a company, whatever its state, or nil when it has none.
	Get(ctx context.Context, projectID, tenantID, userID string) (*identity.TenantMembership, error)
}

// Rules are the rules companies have. *tenant.Service is them.
type Rules interface {
	identity.Rules
	// GroupGone takes what a company's rule asks of the people in a group out of the rule, with a line in the audit list,
	// and does nothing where the rule does not name the group. The company is held until the transaction ends either way,
	// so that nobody names the group meanwhile.
	GroupGone(ctx context.Context, tenantID, groupID string) error
}

// Inviter invites a joiner whom the directory makes no account for: one at an address that is not the company's to give
// out, and everybody new where the project lets this company make none.
type Inviter interface {
	// DirectoryMakes says whether the project lets the directory of a company make accounts for its people.
	DirectoryMakes(ctx context.Context, tenantID string) (bool, error)
	// Invite sends an invitation to be a member, unless one is open for the address.
	Invite(ctx context.Context, tenantID string, address identity.Name) error
	// Uninvite revokes the open invitation of an address, where there is one.
	Uninvite(ctx context.Context, tenantID string, address identity.Name) error
}

// Origins says where the project of the context is reached. own is false where that is the server's own address, which
// serves every project and needs the project named in a path.
type Origins interface {
	Origin(ctx context.Context) (origin string, own bool, err error)
}

// Owners says whether the console lets the owners of projects change an integration. It refuses where it does not.
type Owners interface {
	MayChange(ctx context.Context, integration string) error
}

// Steps runs a step of an upgrade once for the whole installation, in one transaction with the record that it ran, and
// says whether it ran now. What waits of it runs again, by the project it waits for, until somebody has it forgotten.
type Steps interface {
	InParts(ctx context.Context, name string,
		do func(ctx context.Context, first bool, waited []string) (waits []string, err error)) (bool, error)
	Forget(ctx context.Context, name, part string) error
}

// Deps is what the Service works with. Served says that this server serves directories at all, and MainProject is the
// project the server's own address stands for.
type Deps struct {
	DB            *store.DB
	Tokens        *store.DirectoryTokens
	People        *store.DirectoryPeople
	Groups        *store.DirectoryGroups
	AppLines      *store.AppLines
	ProjectTokens *store.ProjectSCIMTokens
	Names         Names
	Users         Users
	Keeper        Keeper
	Places        Places
	Inviter       Inviter
	Origins       Origins
	Owners        Owners
	Steps         Steps
	Accounts      identity.Accounts
	Rules         Rules
	Members       identity.Members
	Leaving       identity.Leaving
	Proofs        identity.Proofs
	Projects      identity.Projects
	Events        identity.Events
	Apps          identity.Apps
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now         func() int64
	Logger      *zap.Logger
	Served      bool
	MainProject string
}

// Service is a company's directory and the project's. It is the only writer of directory_tokens, directory_people,
// directory_group_people and project_scim_tokens, and of the groups that a directory sends.
type Service struct {
	db            *store.DB
	tokens        *store.DirectoryTokens
	people        *store.DirectoryPeople
	groups        *store.DirectoryGroups
	appLines      *store.AppLines
	projectTokens *store.ProjectSCIMTokens
	names         Names
	users         Users
	keeper        Keeper
	places        Places
	inviter       Inviter
	origins       Origins
	owners        Owners
	steps         Steps
	accounts      identity.Accounts
	rules         Rules
	members       identity.Members
	leaving       identity.Leaving
	proofs        identity.Proofs
	projects      identity.Projects
	events        identity.Events
	apps          identity.Apps
	logger        *zap.Logger
	served        bool
	mainProject   string
	refused       *trail
	now           func() int64
}

var _ identity.Waiting = (*Service)(nil)

// New makes the Service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db:            d.DB,
		tokens:        d.Tokens,
		people:        d.People,
		groups:        d.Groups,
		appLines:      d.AppLines,
		projectTokens: d.ProjectTokens,
		names:         d.Names,
		users:         d.Users,
		keeper:        d.Keeper,
		places:        d.Places,
		inviter:       d.Inviter,
		origins:       d.Origins,
		owners:        d.Owners,
		steps:         d.Steps,
		accounts:      d.Accounts,
		rules:         d.Rules,
		members:       d.Members,
		leaving:       d.Leaving,
		proofs:        d.Proofs,
		projects:      d.Projects,
		events:        d.Events,
		apps:          d.Apps,
		logger:        d.Logger,
		served:        d.Served,
		mainProject:   d.MainProject,
		refused:       &trail{last: map[string]refusedCalls{}},
		now:           now,
	}
}

// What waits for a person a directory sent (directory_people.waiting).
const (
	waitsForOff     = "off"
	waitsForDelete  = "delete"
	waitsForAddress = "address"
	waitsForHolder  = "holder"
)

// errChanged says that a person changed between the read and the write of one message. write starts the message again.
var errChanged = errors.New("the person changed while the directory's message was carried out")

// changedTries is how often a message is carried out again when the person changed underneath it.
const changedTries = 3

// write carries out one message of a directory, or one decision of an admin about it, as one transaction, and one
// after the other for each directory. An empty tenantID is the project's own directory. What somebody else changed
// meanwhile makes it start again from what is there now, so a message is never carried out on what it read too early.
// A message whose token is not good any more when its turn comes changes nothing.
func (s *Service) write(ctx context.Context, tenantID string, do func(ctx context.Context) error) error {
	for range changedTries {
		err := s.db.InTx(ctx, func(ctx context.Context) error {
			if err := s.turn(ctx, tenantID); err != nil {
				return fmt.Errorf("waiting for the turn of a directory: %w", err)
			}
			if err := s.stillSpeaks(ctx, tenantID); err != nil {
				return err
			}
			return do(ctx)
		})
		if !errors.Is(err, errChanged) {
			return err
		}
	}
	return identity.Refuse(connect.CodeAborted, refusal.DirectoryHumanChangedSince,
		"This person was changed at the same time. Please send it again.")
}

// turn makes everything else one directory is to do wait for the end of the transaction. It is the first lock of one,
// before any account, and only the transactions of write take it. Arrived runs in those of others and never does, so
// nobody waits in a circle. Where there is no row there is no lock, and what an admin decides about people after the
// token went is done all the same.
func (s *Service) turn(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return s.projectTokens.Turn(ctx)
	}
	return s.tokens.Turn(ctx, tenantID)
}
