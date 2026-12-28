package oauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// Default Microsoft Azure AD common-endpoint URLs.
const (
	microsoftAuthorizationFormat = "https://login.microsoftonline.com/%s/oauth2/v2.0/authorize"
	microsoftExchangeEndpoint    = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
	microsoftJWKSURL             = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
	microsoftIssuerFormat        = "https://login.microsoftonline.com/%s/v2.0"
)

// MicrosoftConfig configures a Microsoft Azure AD Exchanger.
type MicrosoftConfig struct {
	ClientID     string
	ClientSecret string

	// Prompt is the OAuth `prompt` value sent on the authorization request
	// (e.g. "select_account" to force the account chooser). Empty omits it,
	// falling back to Microsoft's default behaviour.
	Prompt string

	HTTPClient *http.Client

	// AuthorizationURL overrides the authorization endpoint. Optional.
	AuthorizationURL string

	// TokenURL overrides the token endpoint. Optional.
	TokenURL string

	// JWKSURL overrides the JWKS endpoint. Optional.
	JWKSURL string

	// TenantID controls the default tenant segment in the authorization
	// endpoint when AuthorizationURL is not set, AND pins verification to a
	// single Azure AD directory: a token whose `tid` is not this value is
	// rejected. A meta value ("common"/"organizations"/"consumers") is a
	// multi-tenant marker and does NOT pin. Optional; empty/"common" keeps the
	// multi-tenant default.
	TenantID string

	// AllowedTenants is an allow-list of Azure AD directory (tenant) GUIDs:
	// when non-empty, a token whose `tid` is not a member is rejected. It is the
	// multi-tenant counterpart to the single TenantID pin — several trusted
	// tenants instead of exactly one. Azure always stamps `tid` as a directory
	// GUID, so entries must be GUIDs (matched case-insensitively); a
	// verified-domain string would never match and is rejected at config time.
	// Empty imposes no allow-list.
	AllowedTenants []string

	// IssuerFormat is a fmt.Sprintf format string into which the
	// token's `tid` (tenant id) claim is interpolated to derive the
	// expected issuer. Optional; defaults to the Microsoft format.
	// In tests, set this to e.g. "%s" plus a fixed test issuer.
	IssuerFormat string

	JWKSCacheTTL time.Duration
	Now          func() time.Time
}

type microsoftExchanger struct {
	cfg    MicrosoftConfig
	client *http.Client
	jwks   *jwksCache
}

// NewMicrosoft returns an Exchanger for Microsoft Azure AD.
func NewMicrosoft(cfg MicrosoftConfig) Exchanger {
	if cfg.TokenURL == "" {
		cfg.TokenURL = microsoftExchangeEndpoint
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = microsoftJWKSURL
	}
	if cfg.IssuerFormat == "" {
		cfg.IssuerFormat = microsoftIssuerFormat
	}
	if cfg.JWKSCacheTTL == 0 {
		cfg.JWKSCacheTTL = time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg.HTTPClient
	if client == nil {
		client = defaultHTTPClient()
	}
	return &microsoftExchanger{
		cfg:    cfg,
		client: client,
		jwks:   newJWKSCache(cfg.JWKSURL, cfg.JWKSCacheTTL, client),
	}
}

// microsoftIDClaims captures the subset of an MS ID token we use.
// MS tokens may carry email under "email", "preferred_username", or
// "upn"; we coalesce in that order.
type microsoftIDClaims struct {
	Sub               string `json:"sub"`
	OID               string `json:"oid"` // stable per-user ID across tenants
	TID               string `json:"tid"` // tenant id
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	UPN               string `json:"upn"`
	Name              string `json:"name"`
	Picture           string `json:"picture"`
	Iss               string `json:"iss"`

	// Nonce is the caller's, VERBATIM (unlike Apple, whose kit hashes it).
	Nonce string `json:"nonce"`

	// IDP is who the person signed in with, where that is not the directory
	// itself: they are a guest there (see livesIn).
	IDP string `json:"idp"`

	// VerifiedEmail is honored only as a NEGATIVE signal: when present and false
	// the email is unproven whatever else is said of it. A true value does NOT
	// by itself authorize trust — the nOAuth guard requires a tenant pin OR
	// xms_edov (see microsoftEmailTrusted).
	VerifiedEmail *bool `json:"verified_email"`

	// XMSEdov ("email domain owner verified") is Microsoft's polymorphic
	// assertion (JSON bool OR string "true"/"false") that the issuing tenant is
	// verified to own the email's domain. It is the claim that defends against
	// the nOAuth cross-tenant email-spoofing vector: on a multi-tenant token
	// (issuer derived from the token's own tid, no tenant pin) the email is
	// trusted for account federation ONLY when xms_edov is true — absent/false
	// leaves the email unverified.
	XMSEdov interface{} `json:"xms_edov"`
}

// microsoftTenantPin holds the deployment/project tenant-pinning inputs shared
// by the hosted exchanger and the native verifier. A configured single TenantID
// or a non-empty AllowedTenants list means the operator vouches for the
// issuing tenant(s), which is itself sufficient to trust the token's email.
type microsoftTenantPin struct {
	TenantID       string
	AllowedTenants []string
}

// microsoftMetaTenants are the Azure AD "meta" tenant segments that denote a
// MULTI-tenant configuration rather than a single directory. A real token's
// `tid` is always a concrete directory GUID, so treating one of these as a pin
// would reject every genuine token; they mean "no tenant pin" instead.
var microsoftMetaTenants = map[string]bool{"common": true, "organizations": true, "consumers": true}

// enforce checks a token's tid against the pin and reports whether the tenant
// was pinned. TenantID (a single directory) and AllowedTenants (a set) form the
// UNION of accepted tenants: when a pin is configured, tid is accepted if it
// equals TenantID OR is a member of AllowedTenants; matching either is enough.
// A configured pin that tid satisfies none of is a hard reject
// (ErrIdentityVerification). A meta TenantID ("common"/"organizations"/
// "consumers") is not a pin. pinned is true only when a real constraint was
// configured and satisfied — the signal that the deployment vouches for the
// issuing tenant. Azure stamps `tid` as a directory GUID; GUIDs are
// case-insensitive, so every comparison folds.
func (p microsoftTenantPin) enforce(tid string) (pinned bool, err error) {
	pinTenant := p.TenantID != "" && !microsoftMetaTenants[strings.ToLower(p.TenantID)]
	if !pinTenant && len(p.AllowedTenants) == 0 {
		// No real pin configured (empty, or only a meta TenantID) → multi-tenant.
		return false, nil
	}
	if pinTenant && strings.EqualFold(tid, p.TenantID) {
		return true, nil
	}
	if containsFold(p.AllowedTenants, tid) {
		return true, nil
	}
	return false, fmt.Errorf("%w: tenant not allowed", ErrIdentityVerification)
}

// containsFold reports whether needle case-insensitively equals any element of
// haystack (used for GUID membership, which is case-insensitive).
func containsFold(haystack []string, needle string) bool {
	for _, h := range haystack {
		if strings.EqualFold(h, needle) {
			return true
		}
	}
	return false
}

// microsoftEmailTrusted decides whether a Microsoft token's email may be
// treated as VERIFIED for account federation, the nOAuth guard applied
// identically by the hosted exchanger and the native verifier. The only
// legitimate proofs are: the issuing tenant is pinned (the deployment/project
// vouches for it), OR the token carries xms_edov==true (Microsoft asserts the
// tenant is verified to own the email's domain). A non-standard
// verified_email==true is deliberately NOT trusted on its own — an attacker
// tenant can set it just like the email itself; verified_email is honoured only
// as a NEGATIVE signal, by microsoftIdentity. When this returns false the email
// is unproven.
func microsoftEmailTrusted(pinned bool, claims *microsoftIDClaims) bool {
	return pinned || claimIsTrue(claims.XMSEdov)
}

func (m *microsoftExchanger) Exchange(ctx context.Context, params ExchangeParams) (*Identity, error) {
	if m.cfg.ClientID == "" || m.cfg.ClientSecret == "" {
		return nil, errNoClient
	}

	// Microsoft requires the scope on the token request; the rest of the
	// authorization-code grant is the shared OIDC form.
	form := codeExchangeForm(m.cfg.ClientID, m.cfg.ClientSecret, params)
	form.Set("scope", "openid email profile")

	tr, err := oidcTokenExchange(ctx, m.client, m.cfg.TokenURL, form)
	if err != nil {
		return nil, err
	}

	tok, err := m.verifyIDToken(ctx, tr.IDToken)
	if err != nil {
		return nil, err
	}

	return microsoftIdentity(&tok.claims, tok.pinned, params.AllowUnverifiedEmail)
}

// microsoftPrivateTenant is the directory every private Microsoft account is in. It belongs to no organisation, so
// what it says of a domain proves nothing of who runs the account.
const microsoftPrivateTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

// microsoftSTS is the name a directory goes by where a token says who somebody signed in with. The issuer of a token is
// the other name it has.
const microsoftSTS = "https://sts.windows.net/%s/"

// livesIn says whether the account is the directory's own and not that of a guest. xms_edov does not say it: Microsoft
// also says that of a guest who came with a private account or a code by mail. Anybody can open a directory and be a
// guest in it, with a private account on a work address they once had.
//
// The claim is there for every guest; where it is not, the issuer is meant.
// https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference
func (c *microsoftIDClaims) livesIn() bool {
	return c.IDP == "" || c.IDP == c.Iss || strings.EqualFold(c.IDP, fmt.Sprintf(microsoftSTS, c.TID))
}

// microsoftIdentity is who the claims of a verified token are about. The page and the kit both use it, so they cannot
// come to say different things of one directory.
//
// The address is verified only where microsoftEmailTrusted takes it: any directory can put any address into its tokens.
// The organisation is known only where the directory proved the domain of the address, and the account is one of its
// own. That the caller trusts a directory says nothing about a domain.
func microsoftIdentity(claims *microsoftIDClaims, pinned, allowUnverified bool) (*Identity, error) {
	email := claims.address()
	vouched := email != "" && microsoftEmailTrusted(pinned, claims) &&
		(claims.VerifiedEmail == nil || *claims.VerifiedEmail)
	if err := refuseUnvouched(allowUnverified, email, vouched); err != nil {
		return nil, err
	}
	subject := claims.OID
	if subject == "" {
		subject = claims.Sub
	}
	if subject == "" {
		return nil, fmt.Errorf("%w: missing subject", ErrIdentityVerification)
	}
	id := &Identity{
		ProviderUserID: subject,
		Email:          email,
		EmailVerified:  vouched,
		Name:           claims.Name,
		AvatarURL:      claims.Picture,
		Provider:       "microsoft",
	}
	if vouched && claimIsTrue(claims.XMSEdov) && claims.livesIn() && !strings.EqualFold(claims.TID, microsoftPrivateTenant) {
		id.OrganisationDomain = email[strings.LastIndex(email, "@")+1:]
	}
	return id, nil
}

// address is the first of the claims that hold one, or empty where that is no address.
func (c *microsoftIDClaims) address() string {
	email := normalEmail(c.Email)
	if email == "" {
		email = normalEmail(c.PreferredUsername)
	}
	if email == "" {
		email = normalEmail(c.UPN)
	}
	if !strings.Contains(email, "@") {
		return ""
	}
	return email
}

func (m *microsoftExchanger) AuthorizationURL(ctx context.Context, redirectURI, state, codeChallenge string) (string, error) {
	if m.cfg.ClientID == "" {
		return "", errNoClient
	}
	authURL := m.cfg.AuthorizationURL
	if authURL == "" {
		tenant := strings.TrimSpace(m.cfg.TenantID)
		if tenant == "" {
			tenant = "common"
		}
		authURL = fmt.Sprintf(microsoftAuthorizationFormat, tenant)
	}

	params := url.Values{}
	params.Set("client_id", m.cfg.ClientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("response_type", "code")
	params.Set("scope", "openid email profile")
	if prompt := promptFor(ctx, m.cfg.Prompt); prompt != "" {
		params.Set("prompt", prompt)
	}
	if err := addPKCEParams(params, state, codeChallenge); err != nil {
		return "", err
	}
	return buildAuthorizationURL(authURL, params)
}

// verifyIDToken validates the ID token a code was swapped for.
func (m *microsoftExchanger) verifyIDToken(ctx context.Context, raw string) (*microsoftToken, error) {
	pin := microsoftTenantPin{TenantID: m.cfg.TenantID, AllowedTenants: m.cfg.AllowedTenants}
	tok, err := readMicrosoftToken(ctx, m.jwks, raw, m.cfg.IssuerFormat, pin)
	if err != nil {
		return nil, err
	}
	if err := checkAudience(tok, m.cfg.ClientID); err != nil {
		return nil, err
	}
	if err := checkTokenTimes(tok, m.cfg.Now()); err != nil {
		return nil, err
	}
	return tok, nil
}

// microsoftToken is an ID token that Microsoft signed, for a directory that may sign people in here.
type microsoftToken struct {
	jwt.Token
	claims microsoftIDClaims
	// pinned says that the caller named the directory: a tenant id or an allow-list that the token's tid is in.
	pinned bool
}

// readMicrosoftToken is what the page and the kit ask of a token alike. Microsoft's issuer and the pin both hang on the
// directory that the token itself names (`tid`), so its claims are read before either is checked. Whom the token is for
// and how long it is taken are left to the caller.
func readMicrosoftToken(ctx context.Context, keys *jwksCache, raw, issuerFormat string, pin microsoftTenantPin) (*microsoftToken, error) {
	payload, key, err := signedPayload(ctx, keys, raw, jwa.RS256)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIdentityVerification, err)
	}
	tok := &microsoftToken{}
	if tok.Token, err = readClaims(payload); err != nil {
		return nil, err
	}
	if err = decodeClaims(payload, &tok.claims); err != nil {
		return nil, err
	}
	if tok.claims.TID == "" {
		return nil, fmt.Errorf("%w: missing tid", ErrIdentityVerification)
	}
	if tok.pinned, err = pin.enforce(tok.claims.TID); err != nil {
		return nil, err
	}
	iss := tok.Issuer()
	if iss != fmt.Sprintf(issuerFormat, tok.claims.TID) {
		return nil, fmt.Errorf("%w: bad iss: %s", ErrIdentityVerification, iss)
	}
	if !microsoftKeySigns(key, tok.claims.TID, iss) {
		return nil, fmt.Errorf("%w: the key that signed the token is not for issuer %s", ErrIdentityVerification, iss)
	}
	return tok, nil
}

// microsoftKeyTenant stands in the issuer of a key for the directory of whichever token it signed.
var microsoftKeyTenant = regexp.MustCompile(`(?i)\{tenantid\}`)

// microsoftKeySigns says whether one of Microsoft's keys may sign for an issuer. One document has the keys of every
// directory and those of private accounts, and each key says whom it signs for. Whoever gets hold of one that is for
// private accounts must not open the accounts of companies with it.
//
// A key that names no issuer is not from that document, and there is nothing to compare.
// https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
func microsoftKeySigns(key jwk.Key, tid, issuer string) bool {
	named, there := key.Get("issuer")
	if !there {
		return true
	}
	its, _ := named.(string)
	return microsoftKeyTenant.ReplaceAllLiteralString(its, tid) == issuer
}
