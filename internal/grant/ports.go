package grant

import (
	"context"
	"encoding/json"
	"time"

	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// Visitors reads everything a door asks about somebody.
type Visitors interface {
	// Visitor returns a session at the door of a company, or at the person's own space where tenantID is empty. The
	// rules in it are readable: one that is not is an error here. network is where the person asks from.
	Visitor(ctx context.Context, sid, tenantID, network string) (identity.Visitor, error)
	// OfAccount returns an account at the same door with no session: it has proved nothing, and calls from no network.
	// Nil is no such account. Its place, its identifiers, the rules and the settings are those of now.
	OfAccount(ctx context.Context, userID, tenantID string) (*identity.Visitor, error)
}

// People reads accounts.
type People interface {
	// Account returns an account, or nil when there is none.
	Account(ctx context.Context, userID string) (*identity.User, error)
}

// NonHumans reads non-human identities. *store.NonHumanAccounts is one.
type NonHumans interface {
	// Get returns an account, or nil when the project has none with that id.
	Get(ctx context.Context, projectID, id string) (*store.NonHumanAccount, error)
	// ByOwner returns those a person owns.
	ByOwner(ctx context.Context, projectID, ownerUserID string) ([]store.NonHumanAccount, error)
}

// NonHumanDoors reads how an identity, and the person it stands with, stand at a company. *store.NonHumanDoors is one.
type NonHumanDoors interface {
	// Look reads it and locks nothing. A company that is not there gives the zero value.
	Look(ctx context.Context, projectID, tenantID, identityID, humanID string) (store.NonHumanStanding, error)
	// At reads the same with the company and both places kept from changing until the transaction ends.
	At(ctx context.Context, projectID, tenantID, identityID, humanID string) (store.NonHumanStanding, error)
}

// Groups reads who belongs together. *store.Groups is one.
type Groups interface {
	// OfUser returns the groups somebody is in, the project's and every company's.
	OfUser(ctx context.Context, userID string) ([]store.Group, error)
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

// AppLines says whom an app lets in.
type AppLines interface {
	// Fit says whether any line of an app fits somebody at the door of whoever owns the app. groupIDs are the groups
	// they are in.
	Fit(ctx context.Context, clientID string, v identity.Visitor, groupIDs []string) (bool, error)
}

// Documents reads what a program says of itself at its own address. *document.Fetcher is one.
type Documents interface {
	// Document fetches the document of an address, and says for how many milliseconds it is good. An error that is
	// document.ErrSilent says that the host gave no answer, and any other that its answer is no such document.
	Document(ctx context.Context, address document.Address) (document.Document, int64, error)
	// Keys fetches the keys that a document names an address for.
	Keys(ctx context.Context, address document.Address, url string) (json.RawMessage, error)
}

// Origins says where the project's own pages are.
type Origins interface {
	// Of returns the https origin of the project, from its settings and never from the request. It is the issuer of every
	// token.
	Of(ctx context.Context) (string, error)
}

// Signer signs what a service can check with the project's published keys.
type Signer interface {
	jwt.KeyProvider
	// SignProgramToken signs an access token of a program. Its header says typ "at+jwt", so that nothing takes it for a
	// session's token or an id token.
	SignProgramToken(ctx context.Context, claims map[string]any) (string, error)
}

// Limiter counts tries within a window.
type Limiter interface {
	// Allow counts one try of a key, and says whether it is still within the limit.
	Allow(key string, now time.Time) bool
}
