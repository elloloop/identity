// Package connection is a company's own sign-in: the identity provider it connects, by OpenID Connect or by SAML.
//
// A company has one connection on for each of its domains at most, and a draft beside it. A draft signs nobody in. It
// turns on when an owner, or the member an owner named, comes in through it from their own session, so a company is
// never left with a sign-in that nobody has seen work. What a provider says counts only for addresses on the
// company's own verified domains.
package connection

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// The protocols a connection speaks.
const (
	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"
)

// The states of a connection.
const (
	StateDraft = "draft"
	StateOn    = "on"
	StateOff   = "off"
)

// Attempts finds the proof an answer from a company's page belongs to.
type Attempts interface {
	// BySecret returns the attempt of one way whose secret has this digest and that may still be answered, or nil.
	BySecret(ctx context.Context, way string, secretSHA256 []byte) (*identity.ProofAttempt, error)
}

// Domains reads the domains a company added.
type Domains interface {
	Of(ctx context.Context, tenantID string) ([]identity.Domain, error)
}

// Places reads somebody's place in a company.
type Places interface {
	// Place returns it whatever its status is, or nil.
	Place(ctx context.Context, tenantID, userID string) (*identity.TenantMembership, error)
}

// WaysLeft counts who would be shut out. Trying a rule and removing a connection count the same way, so they never
// say different things about one company.
type WaysLeft interface {
	// ShutOut says how many people who belong to the company now could enter it no way at all with only these of its
	// connections on, under the rule it has.
	ShutOut(ctx context.Context, tenantID string, left []identity.SignInConnection) (int, error)
}

// Subjects ends the accounts at a provider that identifiers name, when the connection to it goes.
type Subjects interface {
	EndSource(ctx context.Context, kind, source string) (int, error)
}

// Names reads what accounts are known by.
type Names interface {
	// Of returns every live identifier of some accounts.
	Of(ctx context.Context, userIDs ...string) ([]identity.Identifier, error)
}

// Issuers speaks OpenID Connect with any provider. The rules for an ID token live there once, for the providers a
// project offers and for a company's own: the signature by a key the issuer publishes, the issuer, the audience, the
// times and the nonce.
type Issuers interface {
	// Page returns the address of the issuer's sign-in page with this query added.
	Page(ctx context.Context, issuer string, query url.Values) (string, error)
	// Redeem swaps a code for the issuer's signed answer and returns its claims, once all of the rules hold.
	Redeem(ctx context.Context, issuer, clientID, clientSecret, nonce string, p oauth.ExchangeParams) (map[string]any, error)
	// Reach reads the issuer's description and its keys now, past any cache, and says what is wrong with them.
	Reach(ctx context.Context, issuer string) error
}

// Origins says at which https address the project's own pages are, from its settings and never from the request.
type Origins interface {
	Of(ctx context.Context) (string, error)
}

// Returns says whether an app's address is one the project lets a sign-in come back to.
type Returns interface {
	Allows(ctx context.Context, address string) (bool, error)
}

// Deps is what a Service needs.
//
// HTTP reads SAML metadata from the addresses companies give. It is made by netguard.Policy.NewHTTPClient, which
// refuses every address inside the host's own network at the moment it connects and follows no redirect. Issuers is
// given the same client. SecretKey encrypts client secrets and is 32 bytes.
type Deps struct {
	DB          *store.DB
	Connections *store.SignInConnections
	Attempts    Attempts
	Domains     Domains
	Places      Places
	WaysLeft    WaysLeft
	Subjects    Subjects
	Names       Names
	Events      identity.Events
	Projects    identity.Projects
	Rules       identity.Rules
	Accounts    identity.Accounts
	Issuers     Issuers
	Origins     Origins
	Returns     Returns
	HTTP        *http.Client
	SecretKey   []byte
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service keeps companies' connections and proves addresses through them. It serves identity.Connections, and the
// identity.Prover for the way "company".
type Service struct {
	deps Deps
	now  func() int64
}

// New returns the service of d.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{deps: d, now: now}
}

// Shown is a connection as its company sees it. It never carries the client secret, so it may be kept as the result
// of a call.
type Shown struct {
	ID            string   `json:"id"`
	TenantID      string   `json:"tenant_id"`
	Name          string   `json:"name"`
	Protocol      string   `json:"protocol"`
	Settings      Settings `json:"settings"`
	RedirectURI   string   `json:"redirect_uri"`
	EntityID      string   `json:"entity_id"`
	State         string   `json:"state"`
	MakesAccounts bool     `json:"makes_accounts"`
	Version       int64    `json:"version"`
	LastUsedAtMs  int64    `json:"last_used_at_ms"`
	DomainID      string   `json:"domain_id"`
	ReplacesID    string   `json:"replaces_id"`
	TriedAtMs     int64    `json:"tried_at_ms"`
	TrierUserID   string   `json:"trier_user_id"`
}

// opened is a connection with its settings read and its secret decrypted, as the rules here need it. It stays inside
// this package and is never logged.
type opened struct {
	identity.SignInConnection
	settings Settings
	secret   string
}

// List returns a company's connections as its owners and admins see them, the oldest first, with what to type at the
// provider. No secret is decrypted for it.
func (s *Service) List(ctx context.Context, tenantID string) ([]Shown, error) {
	rows, err := s.deps.Connections.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the connections of a company: %w", err)
	}
	origin, err := s.deps.Origins.Of(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading at which address the project's pages are: %w", err)
	}
	list := make([]Shown, len(rows))
	for i, row := range rows {
		set, err := readSettings(row)
		if err != nil {
			return nil, err
		}
		list[i] = show(row, set, origin)
	}
	return list, nil
}

// show makes what a company sees of a connection. The two addresses to type at the provider are the company's and not
// the connection's, so a draft that takes another's place needs nothing typed again. Both are there for either
// protocol, as a company may change from one to the other. What the server noted beside the settings stays the server's.
func show(c identity.SignInConnection, set Settings, origin string) Shown {
	set.Health, set.Provider = Health{}, Provider{}
	return Shown{
		ID: c.ID, TenantID: c.TenantID, Name: c.Name, Protocol: c.Protocol, Settings: set,
		RedirectURI: returnAddress(origin, c.TenantID), EntityID: entityID(origin, c.TenantID),
		State: c.State, MakesAccounts: c.MakesAccounts, Version: c.Version, LastUsedAtMs: c.LastUsedAtMs,
		DomainID: c.DomainID, ReplacesID: c.ReplacesID, TriedAtMs: c.TriedAtMs, TrierUserID: c.TrierUserID,
	}
}

// open reads the settings and decrypts the secret of a connection. A client that has none keeps none.
func (s *Service) open(c identity.SignInConnection) (opened, error) {
	set, err := readSettings(c)
	if err != nil {
		return opened{}, err
	}
	o := opened{SignInConnection: c, settings: set}
	if len(c.SecretEncrypted) == 0 {
		return o, nil
	}
	if o.secret, err = secretcrypto.Decrypt(string(c.SecretEncrypted), s.deps.SecretKey); err != nil {
		// What decrypting says of it is left out, as that could quote what is kept.
		return opened{}, fmt.Errorf("the client secret of the connection %s cannot be decrypted", c.ID)
	}
	return o, nil
}

// openAll opens every connection of a list.
func (s *Service) openAll(rows []identity.SignInConnection) ([]opened, error) {
	all := make([]opened, len(rows))
	for i, row := range rows {
		var err error
		if all[i], err = s.open(row); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// entityID is what this service calls itself to a company's SAML provider. It is one address for each company, so an
// answer made for one company is never taken for another.
func entityID(origin, tenantID string) string { return origin + "/company/" + url.PathEscape(tenantID) }

// returnAddress is where a company's page sends people back to.
func returnAddress(origin, tenantID string) string { return entityID(origin, tenantID) + "/return" }
