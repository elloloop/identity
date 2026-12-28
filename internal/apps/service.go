// Package apps lets people into other apps with their account, and takes them out again.
//
// An app belongs to a project or to one company. It is opened only through the door of whoever owns it, and only for
// somebody its lines of access fit. Each opening writes one app session, which is all the app is given. Whatever ends
// the right to be there ends the app session in the same transaction, and the app is told, or gets a no when it asks
// or renews.
//
// Everybody who locks rows here takes them in one order: the account, the company's rule, the place, the session, the
// group, the app's client, a request of the app, the visit, and the app sessions last, by their ids. So an opening and
// a removal at the same moment never wait for each other in a circle. The one that comes second sees what the first
// did.
//
// Programs that act for a person are not here. An app here is opened by somebody in a browser.
package apps

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The kinds of an app, as apps.kind says them.
const (
	KindOIDC = "oidc"
	KindSAML = "saml"
	KindGate = "gate"
)

// Whom a line of access is about, as app_access.who_kind says it.
const (
	WhoEveryone = "everyone"
	WhoGroup    = "group"
	WhoRole     = "role"
	WhoHuman    = "person"
)

// Why an app session ended, as app_sessions.ended_why says it. The first ones are written by whoever ends what the
// session hung on, and the last five only here. Whoever ends it for a reason a session has ended for may say that one,
// so any of identity.EndReasons can stand there too.
const (
	EndedSignedOut       = "signed_out"
	EndedSession         = "session_ended"
	EndedLeft            = "left"
	EndedPaused          = "paused"
	EndedSuspended       = "suspended"
	EndedVisits          = "visits_ended"
	EndedRuleChanged     = "rule_changed"
	EndedAccessChanged   = "access_changed"
	EndedTenantSuspended = "tenant_suspended"
	EndedAccountClosed   = "account_closed"
	EndedAppChanged      = "app_changed"
	EndedAppRemoved      = "app_removed"
	EndedRenewalReused   = "renewal_reused"
	EndedExpired         = "expired"
	EndedReplaced        = "replaced"
)

// Limits are the bounds the host sets.
type Limits struct {
	// ProjectApps is how many apps a project may have of its own.
	ProjectApps int
	// Requests is how many requests to open an app may wait at once.
	Requests store.RequestLimits
}

// Deps is what the Service works with.
type Deps struct {
	DB       *store.DB
	Clients  *store.OIDCClients
	Apps     *store.Apps
	Lines    *store.AppLines
	Openings *store.AppSessions
	Requests *store.OIDCAuthorizations
	Consents *store.OIDCConsents

	Projects identity.Projects
	Rules    identity.Rules
	Sessions identity.Sessions
	Ending   identity.Ending
	Events   identity.Events

	Visitors Visitors
	People   People
	Groups   Groups
	Holds    Holds
	Places   Places
	Programs Programs
	Services Services
	Looks    Looks
	Settings Settings
	Origins  Origins
	Signer   Signer
	// SAMLKeys keeps the key that the project's own SAML apps are signed with, TenantKeys those of the companies', each
	// sealed by Seals.
	SAMLKeys   SAMLKeys
	TenantKeys *store.TenantSAMLKeys
	Seals      Seals
	Tries      Limiter
	Meters     Meters

	// HTTP reaches the apps that are told. It refuses addresses inside the host's own network.
	HTTP   *http.Client
	Limits Limits
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service is the apps of a project and of its companies, and who is inside them.
type Service struct {
	d Deps
	// due wakes the loop that tells apps. It holds one wake, so whoever ends many sessions never waits for it.
	due chan struct{}
	now func() int64
}

// New returns the service.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{d: d, due: make(chan struct{}, 1), now: now}
}

var _ identity.Apps = (*Service)(nil)

// Due is where the loop that tells apps waits between its rounds: it receives when somebody was just put out of an app.
func (s *Service) Due() <-chan struct{} { return s.due }

// Registered is an app as it stands: its client, what makes it an app people open, and its lines in their order.
type Registered struct {
	Client store.OIDCClient
	App    identity.App
	Lines  []identity.AppAccess
}

// in returns the context for work on the project a request names. The caller stays who they are. An empty id is the
// project of the call itself. Whether the caller has a role there was asked by the gate, and is not asked again.
func (s *Service) in(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" || projectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	named, err := s.d.Projects.With(ctx, projectID)
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("reading the project named: %w", err)
	}
	return named, nil
}

// registered reads an app as it stands, or nil where no client has the id. A client with no app beside it is read as a
// project's app that nobody may open. The three reads are of one app that is replaced as a whole. Where they have to
// agree, the caller holds the client.
func (s *Service) registered(ctx context.Context, clientID string) (*Registered, error) {
	client, err := s.d.Clients.Get(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading the client of an app: %w", err)
	}
	if client == nil {
		return nil, nil //nolint:nilnil // Nil is no such app.
	}
	app, err := s.d.Apps.Get(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading an app: %w", err)
	}
	var apps []identity.App
	if app != nil {
		apps = append(apps, *app)
	}
	lines, err := s.d.Lines.Of(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("reading the lines of an app: %w", err)
	}
	return &appsTogether([]store.OIDCClient{*client}, apps, lines)[0], nil
}

// owned reads an app of one owner: a company, or the project itself where tenantID is empty. Another owner's app is
// answered like one that does not exist.
func (s *Service) owned(ctx context.Context, tenantID, clientID string) (*Registered, error) {
	noSuchApp := identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "no such app")
	if !goodClientID(clientID) {
		return nil, noSuchApp
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if app == nil || app.App.TenantID != tenantID {
		return nil, noSuchApp
	}
	return app, nil
}
