// Package settings reads and writes what a project sets for itself: the ways it allows, what its people see, and how
// long everything lasts.
//
// A project's settings are sections of its one configuration, and this package keeps two of them whole: ways and look.
// There is one list of every setting (Rows), with what it may be and what it changes. The catalog an owner reads is
// made from it, and every write is held against it, so the two never say different things. There is one writer (Save).
// It refuses what would leave a company with a door nobody can come in by.
//
// A new project starts with what the server's own settings give, written out once. After that nothing is shared: a
// change of the server changes no project, and a value a project leaves empty stays empty, unless its look says that
// the server's is shown.
//
// Everything else reads the settings from the context (identity.ProjectOf), where With and Each put them.
package settings

import (
	"context"
	"sync"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Seals encrypts a project's secrets with the server's key. What is sealed for one project and one binding opens for
// no other.
type Seals interface {
	HasKey() bool
	SealRecordSecret(projectID, binding, value string, now time.Time) (string, error)
	OpenRecordSecret(projectID, binding, ciphertext string) (string, error)
}

// Names finds the addresses kept under a digest key from before.
type Names interface {
	OnOldKey(ctx context.Context, version int32, afterID string, limit int) ([]identity.Identifier, error)
}

// Scopes puts into the context what a project's other sections say, for the code that reads them from there. A project
// that is not there is refused, and so is a suspended one, except where the caller is the host's operator. Forget drops
// what it remembers of a project, once a write of its settings is committed.
type Scopes interface {
	Into(ctx context.Context, projectID string) (context.Context, error)
	Forget(projectID string)
}

// Deps is what the Service works with. Host is the server's own settings, as ReadHost gives them. LookFits says
// whether a look can be drawn. PublicMail says whether a domain is a public mail provider's, which no project may list as
// its own. Record gives the DNS record that shows a domain is a project's. KeepMs is how long a project's settings are
// remembered, 0 for not at all: a write is seen by the server that made it at once, and by others of the same host
// within that time. NoPasswords says that this server takes no password, whatever a project allows.
type Deps struct {
	DB          *store.DB
	Projects    *store.Projects
	Names       Names
	Events      identity.Events
	Seals       Seals
	Scopes      Scopes
	Host        Sections
	LookFits    func(identity.ProjectLook) error
	PublicMail  func(domain string) bool
	Record      func(projectID, domain string) string
	KeepMs      int64
	NoPasswords bool
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
}

// Service reads and writes the settings of projects.
type Service struct {
	db          *store.DB
	projects    *store.Projects
	kept        *store.KeptAddresses
	names       Names
	events      identity.Events
	seals       Seals
	scopes      Scopes
	host        Sections
	lookFits    func(identity.ProjectLook) error
	publicMail  func(domain string) bool
	record      func(projectID, domain string) string
	keepMs      int64
	now         func() int64
	noPasswords bool

	mu         sync.Mutex
	remembered map[string]*known
	epoch      int64
}

// New makes the Service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db:          d.DB,
		projects:    d.Projects,
		kept:        store.NewKeptAddresses(d.DB),
		names:       d.Names,
		events:      d.Events,
		seals:       d.Seals,
		scopes:      d.Scopes,
		host:        d.Host,
		lookFits:    d.LookFits,
		publicMail:  d.PublicMail,
		record:      d.Record,
		keepMs:      d.KeepMs,
		now:         now,
		noPasswords: d.NoPasswords,
		remembered:  map[string]*known{},
	}
}
