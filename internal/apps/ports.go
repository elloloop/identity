package apps

import (
	"context"
	"time"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/samlidp"
)

// Visitors reads everything a door asks about a session.
type Visitors interface {
	// Visitor returns the session at the door of a company, or at the person's own space where tenantID is empty. The
	// rules in it are readable: one that is not is an error here. network is where the person asks from, or empty where
	// that is not asked.
	Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error)
}

// People reads accounts as an app's door and an app see them.
type People interface {
	// Account returns an account, or nil when there is none.
	Account(ctx context.Context, userID string) (*identity.User, error)
	// Standing returns what is true of an account now, as a new token would say it: its role in the project, its kind,
	// and nothing of any company. It is read from the tables and never from a token.
	Standing(ctx context.Context, userID string) (identity.Claims, error)
}

// Groups reads who belongs together. *store.Groups is one.
type Groups interface {
	// Lock returns a group and keeps its members from changing until the transaction ends, or nil when there is none.
	Lock(ctx context.Context, id string) (*store.Group, error)
	// OfUser returns the groups somebody is in, the project's and every company's.
	OfUser(ctx context.Context, userID string) ([]store.Group, error)
	// Some returns those of the groups that exist.
	Some(ctx context.Context, ids []string) ([]store.Group, error)
}

// Holds keeps an account and a session from ending while something is hung on them. *store.Sessions is one.
type Holds interface {
	// HoldAccount keeps an account from being changed, and says whether it may be signed in to.
	HoldAccount(ctx context.Context, userID string) (bool, error)
	// Hold returns a session with its row locked, live or ended, or nil when there is none.
	Hold(ctx context.Context, sid string) (*store.SessionRow, error)
}

// Places reads places in companies. *store.Memberships is one.
type Places interface {
	// Get returns somebody's place in a company, or nil.
	Get(ctx context.Context, projectID, tenantID, userID string) (*identity.TenantMembership, error)
	// Lock returns the places these name, with their rows locked.
	Lock(ctx context.Context, projectID string, which identity.Places) ([]identity.TenantMembership, error)
}

// Programs ends what an app does for people as a program. *grant.Service is one.
type Programs interface {
	// EndApp ends all of it in the transaction that removes the app, and says of how many it was.
	EndApp(ctx context.Context, clientID string) (int, error)
}

// Services reads the services of the project where an app may act for people. *store.ResourceServers is one.
type Services interface {
	// At returns the service with a resource, byte for byte, or nil.
	At(ctx context.Context, resource string) (*identity.ResourceServer, error)
}

// Looks says how companies are shown.
type Looks interface {
	// Shown returns the name, the mark and the state of companies. One that does not exist is left out.
	Shown(ctx context.Context, tenantIDs ...string) (map[string]identity.ShownTenant, error)
}

// Provider is how a project serves its apps, as the host and the project set it.
type Provider struct {
	// On is false where the host or the project does not let accounts open other apps, and SAMLOn where no app may
	// speak SAML.
	On     bool
	SAMLOn bool
	// SignInMaxAgeSeconds is how old a sign-in may be when it opens an app.
	SignInMaxAgeSeconds int64
	// MaxAccessTokenSeconds is the longest an app's access token may last.
	MaxAccessTokenSeconds int64
	// SignInPage is the project's own page that asks somebody to sign in and shows the app, or empty where this
	// service's page does.
	SignInPage string
}

// Settings reads how a project serves its apps.
type Settings interface {
	Provider(ctx context.Context) (Provider, error)
}

// Origins says where the project's own pages are.
type Origins interface {
	// Of returns the https origin of the project, from its settings and never from the request.
	Of(ctx context.Context) (string, error)
}

// Signer signs what an app can check with the project's published keys.
type Signer interface {
	jwt.KeyProvider
	// SignClaims signs an id token.
	SignClaims(ctx context.Context, claims map[string]any) (string, error)
	// SignLogoutToken signs the word that a session ended. Its header says typ "logout+jwt", so that no app can take it
	// for an id token.
	SignLogoutToken(ctx context.Context, claims map[string]any) (string, error)
	// SignOIDCLogoutTicket signs what the page that confirms a sign-out carries.
	SignOIDCLogoutTicket(ctx context.Context, ticket jwt.OIDCLogoutTicket) (string, error)
}

// SAMLKey is what a project signs its SAML answers with. RetiringCertDER is the certificate before it, published until
// RetiringUntilMs so that an app has time to take the new one.
type SAMLKey struct {
	Pair            samlidp.KeyPair
	RetiringCertDER []byte
	RetiringUntilMs int64
}

// SAMLKeys keeps the key of the project's own SAML apps, sealed. A company's apps have a key of the company's.
type SAMLKeys interface {
	// Open returns the key, or nil where the project has none. One that cannot be unsealed is an error, and no other
	// key is given in its place.
	Open(ctx context.Context) (*SAMLKey, error)
	// Replace seals and saves what next makes of the key as it stands, in one change. next is given nil where there is
	// none or where it cannot be unsealed. Where next refuses, nothing is saved. Without a key to seal by it refuses.
	Replace(ctx context.Context, next func(current *SAMLKey) (SAMLKey, error)) error
}

// Limiter counts tries within a window.
type Limiter interface {
	// Allow counts one try of a key, and says whether it is still within the limit.
	Allow(key string, now time.Time) bool
}

// Seals keeps a secret of a row from whoever reads the database. binding names the row, so that what was sealed for one
// opens for no other. *service.ProjectSecretVault is one.
type Seals interface {
	// HasKey says whether the host has a secret to seal by.
	HasKey() bool
	SealRecordSecret(projectID, binding, value string, now time.Time) (string, error)
	OpenRecordSecret(projectID, binding, ciphertext string) (string, error)
}
