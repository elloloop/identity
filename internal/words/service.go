// Package words is everything a person reads that this service writes: the words of each message in each language, the
// message drawn from them, the look of a project and of a company, and the list of places where a name is seen.
//
// Three things hold everywhere in it. The words of a message are text, whoever wrote them, and the only links in one
// are those built here on the project's own address. A value the project left empty stays empty, and is never made up
// from the server's. And what a person or a company typed is shown as theirs, and never becomes a link or markup.
package words

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Whose value a person sees in one place, as Surface.From says it.
const (
	FromProject = "project"
	FromHost    = "host"
	FromNone    = "none"
)

// Settings is what the list of surfaces needs of a project's settings beside its look.
type Settings interface {
	// OwnLook returns the look as the project itself set it, with nothing of the server's in it. ProjectOf(ctx).Look is
	// the one people see, which holds the server's values where the project shows them.
	OwnLook(ctx context.Context) (identity.ProjectLook, error)
	// RelyingParty returns the name a passkey's prompt shows, and whose it is: FromProject, FromHost, or FromNone where
	// the project has none.
	RelyingParty(ctx context.Context) (name, whose string, err error)
	// Clients returns each provider that is switched on, by its name, with whose client it uses: FromProject or
	// FromHost.
	Clients(ctx context.Context) (map[string]string, error)
}

// Mail is what sends the messages drawn here.
type Mail interface {
	// InUse returns the address mail leaves under now, and whose it is: the project's own while its domain is ready,
	// the server's only where the project shows the server's values, and otherwise none, with an empty address.
	InUse(ctx context.Context) (address, whose string, err error)
	// TextsFrom says whose account texts leave from: FromProject, FromHost or FromNone.
	TextsFrom(ctx context.Context) (string, error)
	// Post hands one drawn message to the relay while the caller waits, and keeps the row that says it went. It refuses
	// an address that cannot be reached, as it does for a code.
	Post(ctx context.Context, m identity.Outgoing, d identity.Drawn) error
}

// Addresses finds the caller's own addresses and numbers.
type Addresses interface {
	// Mine returns one live identifier of the caller's own account, in the project the caller is signed in to, or nil.
	Mine(ctx context.Context, identifierID string) (*identity.Identifier, error)
}

// Limiter counts what may be done only so often. AllowWithin says whether one more may be done under a key now.
type Limiter interface {
	AllowWithin(key string, limit int, now time.Time) bool
}

// Deps is what the Service needs. Tests is counted over an hour. Now may be left out: it is the clock then.
type Deps struct {
	DB        *store.DB
	Looks     *store.TenantLooks
	Words     *store.MessageWords
	Languages *store.AccountLanguages
	Library   *Library
	Projects  identity.Projects
	Events    identity.Events
	Settings  Settings
	Mail      Mail
	Addresses Addresses
	Tests     Limiter
	Log       *zap.Logger
	Now       func() int64
}

// Service serves identity.Drawer, identity.Surfaces and identity.Languages, and the calls about what people see.
type Service struct {
	db        *store.DB
	looks     *store.TenantLooks
	words     *store.MessageWords
	languages *store.AccountLanguages
	library   *Library
	projects  identity.Projects
	events    identity.Events
	settings  Settings
	mail      Mail
	addresses Addresses
	tests     Limiter
	log       *zap.Logger
	now       func() int64
}

// New makes the Service. The library is read once, when the server starts (Load).
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db: d.DB, looks: d.Looks, words: d.Words, languages: d.Languages, library: d.Library, projects: d.Projects,
		events: d.Events, settings: d.Settings, mail: d.Mail, addresses: d.Addresses, tests: d.Tests,
		log: d.Log, now: now,
	}
}

var (
	_ identity.Drawer    = (*Service)(nil)
	_ identity.Languages = (*Service)(nil)
)

// in returns the context for work on the project a request names, so that every read, write and audit line lands there.
// The caller stays who they are. An empty id is the project of the call itself.
//
// Whether the caller may work on that project was asked before the call came here (Rule.ProjectRole).
func (s *Service) in(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" || projectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	there, err := s.projects.With(ctx, projectID)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("reading the project named: %w", err)
	}
	return there, nil
}
