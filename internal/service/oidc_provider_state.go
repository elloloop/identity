package service

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/config"
)

// OpenID Connect provider records (ADR-0026). A relying party is an
// OIDCClient of one project; each sign-in it asks for is an
// OIDCAuthorization, the aggregate that owns the request, the human's
// decision, the single-use code and the access token the code was redeemed
// for. Only digests of the client secret, the code and the access token are
// stored.

const (
	OIDCClientConfidential = "confidential"
	OIDCClientPublic       = "public"

	OIDCScopeOpenID  = "openid"
	OIDCScopeProfile = "profile"
	OIDCScopeEmail   = "email"
	OIDCScopeGroups  = "groups"
	OIDCScopeRoles   = "roles"

	OIDCAuthorizationPending  = "pending"
	OIDCAuthorizationApproved = "approved"
	OIDCAuthorizationDenied   = "denied"

	OIDCMutationApprove = "approve"
	OIDCMutationDeny    = "deny"
	OIDCMutationRedeem  = "redeem"

	// OIDCRequestLifetime is how long a human has, from the relying party's
	// redirect, to sign in and decide.
	OIDCRequestLifetime = 10 * time.Minute
	// OIDCCodeLifetime is how long an approved code may wait to be redeemed.
	OIDCCodeLifetime = time.Minute

	// MaxOIDCClientsPerProject bounds a project's registry.
	MaxOIDCClientsPerProject = 100
	// MaxOIDCPendingAuthorizationsPerClient bounds the requests a client
	// may have awaiting a human's decision at once, so that authorization
	// requests, which anyone can make, cannot grow the store without end.
	// A request stops counting when it is decided, revoked or expired
	// (OIDCRequestLifetime).
	MaxOIDCPendingAuthorizationsPerClient = 10000
	// MaxOIDCPendingAuthorizationsPerRequester bounds the share of a
	// client's pending requests one requester (RateLimitSubject: an IPv4
	// address or an IPv6 /64) may hold, so that a few addresses cannot fill
	// the client's whole bound and turn away every human's sign-in. It is
	// small next to the client's bound, and still leaves room for many
	// humans behind one shared address to sign in at once.
	MaxOIDCPendingAuthorizationsPerRequester = 32

	MinOIDCAccessTokenSeconds     = 60
	MaxOIDCAccessTokenSeconds     = 86400
	DefaultOIDCAccessTokenSeconds = 3600
	MinOIDCIDTokenSeconds         = 60
	MaxOIDCIDTokenSeconds         = 3600
	DefaultOIDCIDTokenSeconds     = 300

	maxOIDCRedirects  = 16
	maxOIDCStateBytes = 1024
	// maxOIDCMaxAgeSeconds bounds a request's max_age at one year, far past
	// any sign-in window a project allows, and short of the seconds a
	// time.Duration can hold.
	maxOIDCMaxAgeSeconds   = 365 * 24 * 60 * 60
	maxOIDCNonceBytes      = 512
	maxOIDCClientNameRunes = 200
	MaxOIDCClientPage      = 100
	defaultOIDCClientPage  = 50
)

var (
	// ErrOIDCGrant is every refusal at the token and userinfo endpoints that
	// the protocol answers as invalid_grant or invalid_token: an unknown,
	// expired, spent or revoked code or token, or one bound to another
	// client, redirect or verifier. The caller learns no more than that.
	ErrOIDCGrant = errors.New("invalid OpenID Connect grant")
	// ErrOIDCCodeReused is a code presented after it was redeemed. The store
	// commits the authorization's revocation before returning it, so the
	// access token the first redemption issued stops working (RFC 6749
	// §4.1.2).
	ErrOIDCCodeReused = errors.New("OpenID Connect code reused")
	// ErrOIDCClientRevision is a client update whose expected revision is
	// no longer the stored one.
	ErrOIDCClientRevision = errors.New("OpenID Connect client revision changed")
	// ErrOIDCClientLimit is a project that already holds
	// MaxOIDCClientsPerProject clients.
	ErrOIDCClientLimit = errors.New("the project holds the most OpenID Connect clients it may")
	// ErrOIDCPendingLimit is a client that already has as many requests
	// awaiting a decision as OIDCPendingCaps allows it, or as it allows the
	// request's requester.
	ErrOIDCPendingLimit = errors.New("the client has the most OpenID Connect requests awaiting a decision it may")
	// ErrOIDCClientChanged is a pending request whose client was changed or
	// disabled after the request was made: the human starts again from the
	// application.
	ErrOIDCClientChanged = errors.New("the application changed; start again from it")
	// ErrOIDCPublicClientHasNoSecret is a secret rotation asked of a public
	// client.
	ErrOIDCPublicClientHasNoSecret = errors.New("a public client has no secret")
	// ErrOIDCProviderDisabled is the feature switched off for the server or
	// the project.
	ErrOIDCProviderDisabled = errors.New("OpenID Connect provider is disabled")
	// ErrOIDCReauthenticationRequired is a human whose sign-in is older than
	// the request or the project allows, or whose session is no longer held.
	ErrOIDCReauthenticationRequired = errors.New("reauthentication_required: sign in again to continue to the application")
)

// OIDCSupportedScopes are the scopes a client may be registered for. openid
// is required on every client and request; offline_access is not offered.
var OIDCSupportedScopes = []string{OIDCScopeOpenID, OIDCScopeProfile, OIDCScopeEmail, OIDCScopeGroups, OIDCScopeRoles}

// OIDCClient is a relying party registered in one project. Every update
// advances Revision. An authorization records the revision it was approved
// under, and consent the revision it was given for, so any change to a
// client, a name included, asks every human again and ends the access
// tokens issued before it.
type OIDCClient struct {
	ID                     string
	Name                   string
	Type                   string
	SecretHash             string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	RequirePKCE            bool
	RequireConsent         bool
	AccessTokenSeconds     int64
	IDTokenSeconds         int64
	Disabled               bool
	Revision               int64
	CreatedAtMs            int64
	UpdatedAtMs            int64
	SecretRotatedAtMs      int64
}

func (c *OIDCClient) Clone() *OIDCClient {
	if c == nil {
		return nil
	}
	out := *c
	out.RedirectURIs = cloneOIDCStrings(c.RedirectURIs)
	out.PostLogoutRedirectURIs = cloneOIDCStrings(c.PostLogoutRedirectURIs)
	out.Scopes = cloneOIDCStrings(c.Scopes)
	return &out
}

// cloneOIDCStrings copies a stored list, an empty one as nil: a SQL driver
// reads an empty JSON array back as nil, and every driver must return what
// the others do.
func cloneOIDCStrings(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return slices.Clone(s)
}

// Confidential reports whether the client authenticates at the token
// endpoint with its secret.
func (c *OIDCClient) Confidential() bool { return c.Type == OIDCClientConfidential }

// OIDCClientSettings is what a caller sets on a client: everything but its
// id, type, secret and history. The type is chosen at creation and never
// changes, since a public client has no secret to fall back on.
type OIDCClientSettings struct {
	Name                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	Scopes                 []string
	RequirePKCE            bool
	RequireConsent         bool
	AccessTokenSeconds     int64
	IDTokenSeconds         int64
	Disabled               bool
}

func (s OIDCClientSettings) clone() OIDCClientSettings {
	s.RedirectURIs = slices.Clone(s.RedirectURIs)
	s.PostLogoutRedirectURIs = slices.Clone(s.PostLogoutRedirectURIs)
	s.Scopes = slices.Clone(s.Scopes)
	return s
}

func invalidOIDCClient(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidArgument, reason)
}

// Validate holds a client's settings to the registry's rules: a name
// normalizeText accepts as it stands, since humans read it on the sign-in
// page and a bidirectional override could make one application read as
// another; one to sixteen distinct redirects that are HTTPS, or HTTP on a
// literal loopback address, with no fragment, user info or wildcard; up to
// sixteen post-logout redirects under the same rules; distinct supported
// scopes that include openid; and lifetimes in range. maxAccessSeconds is
// the project's ceiling on access-token lifetimes.
func (s OIDCClientSettings) Validate(clientType string, maxAccessSeconds int64) error {
	name, err := normalizeText("name", s.Name, maxOIDCClientNameRunes)
	if err != nil {
		return err
	}
	if name != s.Name {
		return invalidOIDCClient("name must not begin or end with space")
	}
	if clientType != OIDCClientConfidential && clientType != OIDCClientPublic {
		return invalidOIDCClient("type must be confidential or public")
	}
	if !boundedOAuthStrings(s.RedirectURIs, maxOIDCRedirects) {
		return invalidOIDCClient("1-16 distinct redirect URIs are required")
	}
	for _, uri := range s.RedirectURIs {
		if _, err := oauthRedirect(uri); err != nil {
			return err
		}
	}
	if len(s.PostLogoutRedirectURIs) > 0 && !boundedOAuthStrings(s.PostLogoutRedirectURIs, maxOIDCRedirects) {
		return invalidOIDCClient("at most 16 distinct post-logout redirect URIs")
	}
	for _, uri := range s.PostLogoutRedirectURIs {
		if _, err := oauthRedirect(uri); err != nil {
			return err
		}
	}
	if !boundedOAuthStrings(s.Scopes, len(OIDCSupportedScopes)) || !slices.Contains(s.Scopes, OIDCScopeOpenID) {
		return invalidOIDCClient("scopes must be distinct and include openid")
	}
	for _, scope := range s.Scopes {
		if !slices.Contains(OIDCSupportedScopes, scope) {
			return invalidOIDCClient("unsupported scope " + scope)
		}
	}
	if clientType == OIDCClientPublic && !s.RequirePKCE {
		return invalidOIDCClient("a public client must require PKCE")
	}
	if s.AccessTokenSeconds < MinOIDCAccessTokenSeconds || s.AccessTokenSeconds > min(maxAccessSeconds, MaxOIDCAccessTokenSeconds) {
		return invalidOIDCClient(fmt.Sprintf("access_token_seconds must be %d-%d", MinOIDCAccessTokenSeconds, min(maxAccessSeconds, MaxOIDCAccessTokenSeconds)))
	}
	if s.IDTokenSeconds < MinOIDCIDTokenSeconds || s.IDTokenSeconds > MaxOIDCIDTokenSeconds {
		return invalidOIDCClient(fmt.Sprintf("id_token_seconds must be %d-%d", MinOIDCIDTokenSeconds, MaxOIDCIDTokenSeconds))
	}
	return nil
}

// ValidateNewOIDCClient is the store's check of a client before it is
// created.
func ValidateNewOIDCClient(c *OIDCClient) error {
	if c == nil || !validOIDCClientID(c.ID) || c.Revision != 1 || c.CreatedAtMs <= 0 || c.UpdatedAtMs != c.CreatedAtMs {
		return invalidOIDCClient("invalid initial client record")
	}
	if c.Confidential() != (c.SecretHash != "") || (c.SecretHash != "" && !validSHA256Hex(c.SecretHash)) {
		return invalidOIDCClient("a confidential client, and only one, holds a secret digest")
	}
	return c.settings().Validate(c.Type, MaxOIDCAccessTokenSeconds)
}

// ValidateOIDCClientUpdate is the store's check of a replacement client:
// the same id, type and creation, a revision one past the expected one.
func ValidateOIDCClientUpdate(c *OIDCClient, expectedRevision int64) error {
	if c == nil || !validOIDCClientID(c.ID) || expectedRevision <= 0 || expectedRevision == math.MaxInt64 || c.Revision != expectedRevision+1 || c.UpdatedAtMs <= 0 {
		return invalidOIDCClient("invalid client update")
	}
	if c.Confidential() != (c.SecretHash != "") || (c.SecretHash != "" && !validSHA256Hex(c.SecretHash)) {
		return invalidOIDCClient("a confidential client, and only one, holds a secret digest")
	}
	return c.settings().Validate(c.Type, MaxOIDCAccessTokenSeconds)
}

// ValidateOIDCClientPage holds a listing to its cursor and size bounds.
func ValidateOIDCClientPage(afterID string, limit int) error {
	if (afterID != "" && !validOIDCClientID(afterID)) || limit <= 0 || limit > MaxOIDCClientPage {
		return invalidOIDCClient("invalid client page")
	}
	return nil
}

func (c *OIDCClient) settings() OIDCClientSettings {
	return OIDCClientSettings{Name: c.Name, RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Scopes: c.Scopes, RequirePKCE: c.RequirePKCE, RequireConsent: c.RequireConsent, AccessTokenSeconds: c.AccessTokenSeconds, IDTokenSeconds: c.IDTokenSeconds, Disabled: c.Disabled}
}

func validOIDCClientID(id string) bool {
	return strings.HasPrefix(id, config.OIDCClientIDPrefix) && validOAuthClientID(id)
}

// oidcAuthorizationIDLength is the length of rand.Text, which mints every
// authorization id.
const oidcAuthorizationIDLength = 26

// validOIDCAuthorizationID reports whether id has the shape of an id the
// provider mints: rand.Text's 26 characters of the base32 alphabet.
func validOIDCAuthorizationID(id string) bool {
	return len(id) == oidcAuthorizationIDLength && !strings.ContainsFunc(id, func(r rune) bool {
		return (r < 'A' || r > 'Z') && (r < '2' || r > '7')
	})
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// OIDCAuthorization is one sign-in a relying party asked for. It is created
// pending when the authorization request is valid, decided once by the
// human, redeemed once for an access token, and revoked for good when its
// code is presented twice or the access token is revoked.
type OIDCAuthorization struct {
	ID             string
	ClientID       string
	ClientRevision int64
	RedirectURI    string
	State          string
	Nonce          string
	Challenge      string
	Scopes         []string
	// MaxAgeSec is the request's max_age, or -1 when it sent none. prompt=login
	// arrives as 0.
	MaxAgeSec int64
	// ForceConsent is prompt=consent: consent given before does not count.
	ForceConsent bool
	// RequesterDigest is the SHA-256 digest of the RateLimitSubject the
	// request came from, which OIDCPendingCaps.PerRequester bounds. It is
	// there only to count that bound: an unsalted digest of an address is
	// easily reversed, so a decision clears it, and the sweep deletes an
	// unanswered request, digest and all, once it expires.
	RequesterDigest string
	CreatedAtMs     int64
	ExpiresAtMs     int64
	Status          string
	UserID          string
	SessionID       string
	AuthTimeSec     int64
	// AMR is the amr of the session the human approved from, kept so the
	// tenants claim applies the rule a session's own token is held to: a
	// session a recovery email opened is a member of no tenant through the
	// email's domain.
	AMR               []string
	DecidedAtMs       int64
	CodeHash          string
	CodeExpiresAtMs   int64
	CodeUsedAtMs      int64
	AccessTokenHash   string
	AccessExpiresAtMs int64
	RevokedAtMs       int64
	// RetainUntilMs is when nothing in the record can still be used: the
	// request, its code and its access token have all expired. The sweep
	// deletes records past it.
	RetainUntilMs int64
	Revision      int64
}

func (a *OIDCAuthorization) Clone() *OIDCAuthorization {
	if a == nil {
		return nil
	}
	out := *a
	out.Scopes = cloneOIDCStrings(a.Scopes)
	out.AMR = cloneOIDCStrings(a.AMR)
	return &out
}

// ValidateNewOIDCAuthorization is the store's check of a pending request.
func ValidateNewOIDCAuthorization(a *OIDCAuthorization) error {
	if a == nil || !validOIDCAuthorizationID(a.ID) || !validOIDCClientID(a.ClientID) || a.ClientRevision <= 0 ||
		a.RedirectURI == "" || !validSHA256Hex(a.RequesterDigest) || len(a.State) > maxOIDCStateBytes || len(a.Nonce) > maxOIDCNonceBytes ||
		(a.Challenge != "" && !ValidS256Challenge(a.Challenge)) || !slices.Contains(a.Scopes, OIDCScopeOpenID) ||
		a.MaxAgeSec < -1 || a.CreatedAtMs <= 0 || a.ExpiresAtMs <= a.CreatedAtMs || a.Status != OIDCAuthorizationPending ||
		a.Revision != 1 || a.UserID != "" || a.CodeHash != "" || a.AccessTokenHash != "" || a.RevokedAtMs != 0 || a.RetainUntilMs != a.ExpiresAtMs {
		return fmt.Errorf("%w: invalid OpenID Connect authorization", ErrInvalidArgument)
	}
	return nil
}

// OIDCAuthorizationMutation is one transition of an authorization. Every
// driver applies it with ApplyOIDCAuthorizationMutation, inside the write
// that stores the result, so the three agree on every outcome.
type OIDCAuthorizationMutation struct {
	Operation string
	AtMs      int64
	// Approve
	ExpectedRevision int64
	UserID           string
	SessionID        string
	AuthTimeSec      int64
	AMR              []string
	CodeHash         string
	CodeExpiresAtMs  int64
	// Redeem (CodeHash names the code presented)
	AccessTokenHash   string
	AccessExpiresAtMs int64
}

// ApplyOIDCAuthorizationMutation returns the authorization after m, or why
// m is refused. A refused mutation changes nothing, with one exception: a
// redemption of a code already redeemed returns the authorization revoked
// together with ErrOIDCCodeReused, and the store commits that revocation.
func ApplyOIDCAuthorizationMutation(cur *OIDCAuthorization, m OIDCAuthorizationMutation) (*OIDCAuthorization, error) {
	if cur == nil || m.AtMs <= 0 {
		return nil, ErrOIDCGrant
	}
	next := cur.Clone()
	next.Revision++
	switch m.Operation {
	case OIDCMutationApprove:
		if cur.Status != OIDCAuthorizationPending || cur.RevokedAtMs != 0 || m.AtMs >= cur.ExpiresAtMs || m.ExpectedRevision != cur.Revision ||
			m.UserID == "" || m.SessionID == "" || m.AuthTimeSec <= 0 || !validSHA256Hex(m.CodeHash) || m.CodeExpiresAtMs <= m.AtMs {
			return nil, ErrOIDCGrant
		}
		next.Status, next.DecidedAtMs, next.RequesterDigest = OIDCAuthorizationApproved, m.AtMs, ""
		next.UserID, next.SessionID, next.AuthTimeSec, next.AMR = m.UserID, m.SessionID, m.AuthTimeSec, cloneOIDCStrings(m.AMR)
		next.CodeHash, next.CodeExpiresAtMs = m.CodeHash, m.CodeExpiresAtMs
	case OIDCMutationDeny:
		// A refusal names no revision: whatever the request has become
		// while pending, the admitted human may end it.
		if cur.Status != OIDCAuthorizationPending || cur.RevokedAtMs != 0 || m.AtMs >= cur.ExpiresAtMs {
			return nil, ErrOIDCGrant
		}
		next.Status, next.DecidedAtMs, next.RequesterDigest = OIDCAuthorizationDenied, m.AtMs, ""
	case OIDCMutationRedeem:
		if cur.Status != OIDCAuthorizationApproved || cur.CodeHash == "" || subtle.ConstantTimeCompare([]byte(cur.CodeHash), []byte(m.CodeHash)) != 1 {
			return nil, ErrOIDCGrant
		}
		if cur.CodeUsedAtMs != 0 {
			if cur.RevokedAtMs != 0 {
				return nil, ErrOIDCCodeReused
			}
			next.RevokedAtMs = m.AtMs
			return next, ErrOIDCCodeReused
		}
		if cur.RevokedAtMs != 0 || m.AtMs >= cur.CodeExpiresAtMs || !validSHA256Hex(m.AccessTokenHash) || m.AccessExpiresAtMs <= m.AtMs {
			return nil, ErrOIDCGrant
		}
		next.CodeUsedAtMs = m.AtMs
		next.AccessTokenHash, next.AccessExpiresAtMs = m.AccessTokenHash, m.AccessExpiresAtMs
	default:
		return nil, ErrOIDCGrant
	}
	next.RetainUntilMs = max(next.ExpiresAtMs, next.CodeExpiresAtMs, next.AccessExpiresAtMs)
	return next, nil
}

// OIDCConsent is a human's consent to a client, for the scopes and the
// client revision it was given for. A later request within those scopes on
// the same revision does not ask again unless it says prompt=consent.
type OIDCConsent struct {
	UserID         string
	ClientID       string
	ClientRevision int64
	Scopes         []string
	GrantedAtMs    int64
}

func (c *OIDCConsent) Clone() *OIDCConsent {
	if c == nil {
		return nil
	}
	out := *c
	out.Scopes = cloneOIDCStrings(c.Scopes)
	return &out
}

// ValidateOIDCConsent is the store's check of a consent before it is kept.
func ValidateOIDCConsent(c *OIDCConsent) error {
	if c == nil || c.UserID == "" || !validOIDCClientID(c.ClientID) || c.ClientRevision <= 0 || c.GrantedAtMs <= 0 ||
		!boundedOAuthStrings(c.Scopes, len(OIDCSupportedScopes)) || !slices.Contains(c.Scopes, OIDCScopeOpenID) {
		return fmt.Errorf("%w: invalid OpenID Connect consent", ErrInvalidArgument)
	}
	return nil
}

// Covers reports whether the consent answers a request of client at its
// current revision for scopes.
func (c *OIDCConsent) Covers(client *OIDCClient, scopes []string) bool {
	if c == nil || client == nil || c.ClientID != client.ID || c.ClientRevision != client.Revision {
		return false
	}
	for _, scope := range scopes {
		if !slices.Contains(c.Scopes, scope) {
			return false
		}
	}
	return true
}

// OIDCPendingCaps bounds the requests awaiting a decision that
// CreateOIDCAuthorization admits: PerClient for the client as a whole, and
// PerRequester for each requester (OIDCAuthorization.RequesterDigest) of it.
type OIDCPendingCaps struct {
	PerClient    int
	PerRequester int
}

// DefaultOIDCPendingCaps are the bounds the provider holds every client to.
func DefaultOIDCPendingCaps() OIDCPendingCaps {
	return OIDCPendingCaps{PerClient: MaxOIDCPendingAuthorizationsPerClient, PerRequester: MaxOIDCPendingAuthorizationsPerRequester}
}

// OIDCProviderRepository is the OpenID Connect provider's store, scoped to
// one project. Get and Find return nil, nil for a record that does not
// exist. MutateOIDCAuthorization reads the record under a write lock,
// applies ApplyOIDCAuthorizationMutation and stores the result in one
// transaction; it commits the revocation that accompanies
// ErrOIDCCodeReused. UpdateOIDCClient is a compare-and-swap on the stored
// revision (ErrOIDCClientRevision). CreateOIDCClient refuses a project's
// client past MaxOIDCClientsPerProject (ErrOIDCClientLimit) and an id in use
// (ErrAlreadyExists). CreateOIDCAuthorization refuses a request whose
// client already has caps.PerClient pending, unrevoked requests unexpired at
// its CreatedAtMs, or caps.PerRequester such requests from its requester
// (ErrOIDCPendingLimit), counting and inserting as one step.
type OIDCProviderRepository interface {
	CreateOIDCClient(ctx context.Context, client *OIDCClient) error
	GetOIDCClient(ctx context.Context, id string) (*OIDCClient, error)
	ListOIDCClients(ctx context.Context, afterID string, limit int) ([]*OIDCClient, error)
	UpdateOIDCClient(ctx context.Context, client *OIDCClient, expectedRevision int64) error
	CreateOIDCAuthorization(ctx context.Context, authorization *OIDCAuthorization, caps OIDCPendingCaps) error
	GetOIDCAuthorization(ctx context.Context, id string) (*OIDCAuthorization, error)
	FindOIDCAuthorizationByCode(ctx context.Context, codeHash string) (*OIDCAuthorization, error)
	FindOIDCAuthorizationByAccessToken(ctx context.Context, accessTokenHash string) (*OIDCAuthorization, error)
	MutateOIDCAuthorization(ctx context.Context, id string, m OIDCAuthorizationMutation) (*OIDCAuthorization, error)
	GetOIDCConsent(ctx context.Context, userID, clientID string) (*OIDCConsent, error)
	PutOIDCConsent(ctx context.Context, consent *OIDCConsent) error
	DeleteExpiredOIDCAuthorizations(ctx context.Context, beforeMs int64, limit int) error
}
