package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/observability"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

const (
	maxNonHumanIdentityDelegationStateBytes    = 1024
	MaxNonHumanIdentityDelegationListLimit     = 100
	defaultNonHumanIdentityDelegationListLimit = 50
	nonHumanIdentityDelegationChoicePage       = 50
	minPKCEVerifierBytes                       = 43
	maxPKCEVerifierBytes                       = 128
)

var (
	ErrNonHumanIdentityDelegationReauthenticationRequired = errors.New("reauthentication_required: sign in again to manage delegated access")
	ErrNonHumanIdentityDelegationDisabled                 = errors.New("delegated OAuth is disabled")
)

type (
	// NonHumanIdentityDelegationHuman is the human behind a delegated-access
	// call: their account and what their verified access token says about the
	// session.
	NonHumanIdentityDelegationHuman struct {
		UserID string
		SignIn SessionSignIn
	}
	NonHumanIdentityDelegationStart struct {
		ClientID    string
		RedirectURI string
		Resource    string
		Scopes      []string
		Challenge   string
		State       string
	}
	NonHumanIdentityDelegationConsent struct {
		Request                    *NonHumanIdentityAuthorization
		ClientName                 string
		NonHumanIdentities         []*User
		NextNonHumanIdentityOffset int32
		GrantExpiresAtMs           int64
	}
	NonHumanIdentityDelegationTokens struct {
		AccessToken  string
		RefreshToken string
		ExpiresIn    uint64
		Scope        string
	}
	NonHumanIdentityDelegationIntrospection struct {
		Active    bool                   `json:"active"`
		Subject   string                 `json:"sub,omitempty"`
		Kind      string                 `json:"kind,omitempty"`
		Actor     *jwtpkg.DelegatedActor `json:"act,omitempty"`
		Issuer    string                 `json:"iss,omitempty"`
		Project   string                 `json:"project,omitempty"`
		Audience  []string               `json:"aud,omitempty"`
		ClientID  string                 `json:"client_id,omitempty"`
		Scope     string                 `json:"scope,omitempty"`
		GrantID   string                 `json:"grant_id,omitempty"`
		SID       string                 `json:"sid,omitempty"`
		IssuedAt  int64                  `json:"iat,omitempty"`
		ExpiresAt int64                  `json:"exp,omitempty"`
		IsMinor   bool                   `json:"is_minor,omitempty"`
	}
)

type NonHumanIdentityDelegationService struct {
	auth      *AuthService
	base      Repository
	resources ResourceServers
	signer    jwtpkg.DelegatedSigner
	logger    *zap.Logger
}

// NewNonHumanIdentityDelegationService returns the delegated OAuth service.
// resources resolves each project's registered resource servers: the
// control plane's rows, or the default project's from the environment on a
// server without one.
func NewNonHumanIdentityDelegationService(auth *AuthService, repo Repository, resources ResourceServers) (*NonHumanIdentityDelegationService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.NonHumanIdentityDelegationEnabled {
		return nil, ErrNonHumanIdentityDelegationDisabled
	}
	if err := auth.cfg.ValidateNonHumanIdentityDelegation(); err != nil {
		return nil, err
	}
	if _, ok := repo.(NonHumanIdentityDelegationRepository); !ok {
		return nil, errors.New("delegated OAuth requires a supported durable repository")
	}
	signer, ok := auth.signer.(jwtpkg.DelegatedSigner)
	if !ok {
		return nil, errors.New("delegated OAuth requires a signer with the at+jwt profile")
	}
	if resources == nil {
		return nil, errors.New("delegated OAuth requires the projects' resource servers")
	}
	logger := auth.logger
	if logger == nil {
		logger = zap.NewNop()
	}
	return &NonHumanIdentityDelegationService{auth: auth, base: repo, resources: resources, signer: signer, logger: logger}, nil
}

func (s *NonHumanIdentityDelegationService) repo(ctx context.Context) NonHumanIdentityDelegationRepository {
	return s.base.WithProject(s.auth.projectID(ctx)).(NonHumanIdentityDelegationRepository)
}

func nonHumanIdentityDelegationHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// resourceConfigured reports whether the request's project has registered a
// resource server for resource. A lookup that fails answers no: a request
// for a resource the server cannot confirm is refused, never let through.
func (s *NonHumanIdentityDelegationService) resourceConfigured(ctx context.Context, resource string) bool {
	projectID := s.auth.projectID(ctx)
	rec, err := s.resources.ResourceServerFor(ctx, projectID, resource)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Error("resource_server_lookup_failed", zap.String("project_id", projectID), zap.Error(err))
		return false
	}
	return rec != nil
}

// AuthenticateResource authenticates a resource server of the request's
// project by its credential id and secret, and returns its resource. A
// credential of another project, an unknown one and a wrong secret are the
// same ErrUnauthenticated.
func (s *NonHumanIdentityDelegationService) AuthenticateResource(ctx context.Context, id, secret string) (string, error) {
	projectID := s.auth.projectID(ctx)
	rec, err := s.resources.ResourceServer(ctx, projectID, id)
	if err != nil {
		observability.LoggerFor(ctx, s.logger).Error("resource_server_lookup_failed", zap.String("project_id", projectID), zap.Error(err))
		return "", err
	}
	if !authenticateResourceServer(rec, secret) {
		return "", ErrUnauthenticated
	}
	return rec.Resource, nil
}

func (s *NonHumanIdentityDelegationService) Start(ctx context.Context, input NonHumanIdentityDelegationStart) (*NonHumanIdentityAuthorization, error) {
	if slices.Contains(input.Scopes, "openid") || input.State == "" || len(input.State) > maxNonHumanIdentityDelegationStateBytes || !ValidS256Challenge(input.Challenge) || !s.resourceConfigured(ctx, input.Resource) {
		return nil, ErrInvalidArgument
	}
	client, err := s.auth.repo(ctx).GetOAuthClient(ctx, input.ClientID)
	if err != nil {
		return nil, err
	}
	if err = client.ValidateOAuthRequest(input.RedirectURI, input.Resource, input.Scopes, OAuthGrantAuthorizationCode); err != nil {
		return nil, err
	}
	product := ""
	for _, bound := range client.Registration.Resources {
		if bound.Resource == input.Resource {
			product = bound.Product
			break
		}
	}
	if product == "" {
		return nil, ErrPermissionDenied
	}
	now := s.auth.nowMs()
	request := &NonHumanIdentityAuthorization{ID: rand.Text(), ClientID: client.ID, ClientRevision: client.ConsentRevision, RedirectURI: input.RedirectURI, State: input.State, Resource: input.Resource, Product: product, Scopes: slices.Clone(input.Scopes), Challenge: input.Challenge, CreatedAtMs: now, ExpiresAtMs: now + config.NonHumanIdentityDelegationRequestLifetime.Milliseconds(), Decision: NonHumanIdentityAuthorizationPending, Revision: 1}
	if err = s.repo(ctx).CreateNonHumanIdentityAuthorization(ctx, request); err != nil {
		return nil, err
	}
	return request, nil
}

// human is delegatingHuman read from this service's store.
func (s *NonHumanIdentityDelegationService) human(ctx context.Context, human NonHumanIdentityDelegationHuman, grants bool) (*User, error) {
	return s.auth.delegatingHuman(ctx, s.base.WithProject(s.auth.projectID(ctx)), human, grants)
}

// delegatingHuman resolves the human behind a call about what a non-human
// identity may do outside a session, reading their account and their session
// from accounts, a store of the request's project that no session cache
// fronts. grants is whether the call grants, or decides whether to grant,
// authority that outlasts the session (a delegation, a non-human identity
// key's approval): such a call needs a recent sign-in, and is refused to a
// session a recovery hold binds or whose recovery email is gone
// (refuseHeldSession).
func (s *AuthService) delegatingHuman(ctx context.Context, accounts Repository, human NonHumanIdentityDelegationHuman, grants bool) (*User, error) {
	if human.UserID == "" || human.SignIn.SessionID == "" {
		return nil, ErrNonHumanIdentityDelegationReauthenticationRequired
	}
	if grants {
		maxAge := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).delegationReauthMaxAge()
		if !signedInWithin(time.UnixMilli(s.nowMs()), human.SignIn.AuthTimeSec, maxAge) {
			return nil, ErrNonHumanIdentityDelegationReauthenticationRequired
		}
		if err := s.refuseHeldSession(ctx, human.UserID, human.SignIn); err != nil {
			return nil, err
		}
	}
	user, err := accounts.GetUser(ctx, human.UserID)
	if err != nil {
		return nil, err
	}
	if err := s.delegatedOwnerStanding(ctx, user); err != nil {
		return nil, err
	}
	session, err := accounts.GetSessionBySid(ctx, human.SignIn.SessionID)
	if err != nil {
		return nil, err
	}
	if session == nil || session.UserID != human.UserID || session.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityDelegationReauthenticationRequired
	}
	return user, nil
}

// admitHuman is the one rule for whether a human may stand behind a token
// issued outside the refresh of their own session, now: a delegated grant a
// non-human identity holds for its owner, or an OpenID Connect sign-in to
// another application. It is the human's whole admission to the project, as a
// sign-in would judge it: standing (delegatedOwnerStanding), a verified email
// where the deployment requires one, a verified identity and a date of birth
// where the project does, the project's access mode and deny layer, and product's age
// gate. Every issue runs it, so a change to any of them ends the tokens at the
// next one.
func (s *AuthService) admitHuman(ctx context.Context, owner *User, product string) error {
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	if err := s.delegatedOwnerStanding(ctx, owner); err != nil {
		return err
	}
	if s.needsEmailVerification(ctx, owner) {
		return ErrEmailVerificationRequired
	}
	if !owner.IDVVerified {
		required, err := s.requiresIdentityVerification(ctx)
		if err != nil {
			return err
		}
		if required {
			return ErrIDVRequired
		}
	}
	if s.requiresDateOfBirth(ctx) {
		if owner.DateOfBirthMs == nil {
			return ErrDOBRequired
		}
		if err := validateCompletionDOB(owner.DateOfBirthMs, s.nowFunc()); err != nil {
			return ErrDOBRequired
		}
	}
	if err := s.requireAgeGateForDOB(ctx); err != nil {
		return err
	}
	ctx = WithProduct(ctx, product)
	if err := s.enforceAccountAccessLogin(ctx, owner); err != nil {
		return err
	}
	copy := *owner
	s.stampAgeBand(ctx, &copy)
	return s.enforceProductAgeGate(ctx, &copy)
}

func (s *NonHumanIdentityDelegationService) grantExpiry(ctx context.Context, user *User, session *SessionRecord) (int64, error) {
	end, err := s.auth.sessionGrantEnd(ctx, user, session)
	if err != nil {
		return 0, err
	}
	return min(s.auth.nowMs()+int64(s.auth.cfg.NonHumanIdentityDelegationConsentSeconds)*time.Second.Milliseconds(), end), nil
}

// sessionGrantEnd is when anything issued on a human's session outside its
// own refresh must end (a delegated grant, an OpenID Connect access token):
// the session's start plus the refresh-token lifetime, or the governing
// login policy's absolute or idle timeout when shorter. Nothing so issued
// keeps the session active, so its idle bound stays anchored to the
// session's start, and a refresh it never makes cannot let a policy's
// timeouts lapse. A policy that cannot be read is an error, never no limit.
func (s *AuthService) sessionGrantEnd(ctx context.Context, user *User, session *SessionRecord) (int64, error) {
	end := session.CreatedAtMs + s.authPolicy(ctx).RefreshExpiry().Milliseconds()
	_, policy, err := s.governance.resolvePolicy(ctx, s.projectID(ctx), s.logger, user.Email)
	if err != nil {
		return 0, err
	}
	if policy != nil {
		if policy.SessionAbsoluteTimeoutSeconds > 0 {
			end = min(end, session.CreatedAtMs+policy.SessionAbsoluteTimeoutSeconds*time.Second.Milliseconds())
		}
		if policy.SessionIdleTimeoutSeconds > 0 {
			end = min(end, session.CreatedAtMs+policy.SessionIdleTimeoutSeconds*time.Second.Milliseconds())
		}
	}
	return end, nil
}

func (s *NonHumanIdentityDelegationService) GetConsent(ctx context.Context, human NonHumanIdentityDelegationHuman, id string, nonHumanIdentityOffset int) (*NonHumanIdentityDelegationConsent, error) {
	owner, err := s.human(ctx, human, true)
	if err != nil {
		return nil, err
	}
	if !validOAuthClientID(id) || nonHumanIdentityOffset < 0 || nonHumanIdentityOffset > math.MaxInt32-nonHumanIdentityDelegationChoicePage {
		return nil, ErrInvalidArgument
	}
	request, err := s.repo(ctx).GetNonHumanIdentityAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if request == nil || request.Decision != NonHumanIdentityAuthorizationPending || request.ExpiresAtMs <= s.auth.nowMs() || request.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	if err = s.auth.admitHuman(ctx, owner, request.Product); err != nil {
		return nil, err
	}
	client, err := s.auth.repo(ctx).GetOAuthClient(ctx, request.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil || client.ConsentRevision != request.ClientRevision || client.ValidateOAuthRequest(request.RedirectURI, request.Resource, request.Scopes, OAuthGrantAuthorizationCode) != nil {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	choices, err := s.auth.repo(ctx).ListUsers(ctx, UserListFilter{Kinds: UserKindsNonHuman, OwnerUserID: owner.ID, Offset: nonHumanIdentityOffset, Limit: nonHumanIdentityDelegationChoicePage})
	if err != nil {
		return nil, err
	}
	out := &NonHumanIdentityDelegationConsent{Request: request, ClientName: client.Registration.Name, NextNonHumanIdentityOffset: -1}
	for _, nonHumanIdentity := range choices {
		if nonHumanIdentity.IsNonHumanIdentity() && isActiveStatus(nonHumanIdentity.Status) {
			out.NonHumanIdentities = append(out.NonHumanIdentities, nonHumanIdentity)
		}
	}
	if len(choices) == nonHumanIdentityDelegationChoicePage {
		nextOffset := int64(nonHumanIdentityOffset) + int64(len(choices))
		if nextOffset > math.MaxInt32 || nextOffset < 0 {
			return nil, ErrInvalidArgument
		}
		out.NextNonHumanIdentityOffset = int32(nextOffset)
	}
	session, err := s.base.WithProject(s.auth.projectID(ctx)).GetSessionBySid(ctx, human.SignIn.SessionID)
	if err != nil {
		return nil, err
	}
	if session == nil || session.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityDelegationReauthenticationRequired
	}
	out.GrantExpiresAtMs, err = s.grantExpiry(ctx, owner, session)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *NonHumanIdentityDelegationService) Decide(ctx context.Context, human NonHumanIdentityDelegationHuman, id string, revision int64, approve bool, nonHumanIdentityID string) (string, error) {
	if !validOAuthClientID(id) || revision < 1 || (approve && !validOAuthClientID(nonHumanIdentityID)) {
		return "", ErrInvalidArgument
	}
	if _, err := s.human(ctx, human, true); err != nil {
		return "", err
	}
	request, err := s.repo(ctx).GetNonHumanIdentityAuthorization(ctx, id)
	if err != nil {
		return "", err
	}
	if request == nil {
		return "", ErrNonHumanIdentityDelegationGrant
	}
	if !approve {
		nonHumanIdentityID = ""
	}
	authority, err := s.repo(ctx).NonHumanIdentityDelegationAuthority(ctx, human.UserID, nonHumanIdentityID, human.SignIn.SessionID, request.ClientID)
	if err != nil {
		return "", err
	}
	op := NonHumanIdentityDelegationDeny
	code := ""
	now := s.auth.nowMs()
	m := NonHumanIdentityDelegationMutation{Operation: op, AtMs: now, ExpectedRevision: revision, OwnerID: human.UserID, NonHumanIdentityID: nonHumanIdentityID, HumanSID: human.SignIn.SessionID, AuthorityFingerprint: authority.Fingerprint()}
	if approve {
		candidate := request.Clone()
		candidate.OwnerID = human.UserID
		candidate.NonHumanIdentityID = nonHumanIdentityID
		candidate.HumanSID = human.SignIn.SessionID
		if !authority.Valid(candidate) {
			return "", ErrPermissionDenied
		}
		if err = s.auth.admitHuman(ctx, authority.Owner, request.Product); err != nil {
			return "", err
		}
		code = rand.Text()
		m.Operation = NonHumanIdentityDelegationApprove
		m.CodeHash = nonHumanIdentityDelegationHash(code)
		m.CodeExpiresAtMs = min(request.ExpiresAtMs, now+config.NonHumanIdentityDelegationCodeLifetime.Milliseconds())
		m.GrantExpiresAtMs, err = s.grantExpiry(ctx, authority.Owner, authority.HumanSession)
		if err != nil {
			return "", err
		}
	}
	decided, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, id, m)
	if err != nil {
		return "", err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityDelegationConsent, audit.WithActor(human.UserID), audit.WithTarget(decided.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"approved": approve, "non_human_identity_id": decided.NonHumanIdentityID, "client_id": decided.ClientID}))
	redirect, err := url.Parse(decided.RedirectURI)
	if err != nil {
		return "", err
	}
	params := redirect.Query()
	params.Set("state", decided.State)
	params.Set("iss", s.auth.cfg.JWTIssuer)
	if approve {
		params.Set("code", code)
	} else {
		params.Set("error", "access_denied")
	}
	redirect.RawQuery = params.Encode()
	return redirect.String(), nil
}

func ValidPKCEVerifier(verifier string) bool {
	if len(verifier) < minPKCEVerifierBytes || len(verifier) > maxPKCEVerifierBytes {
		return false
	}
	for _, r := range verifier {
		if r < 'a' || r > 'z' {
			if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r) {
				continue
			}
			return false
		}
	}
	return true
}

func VerifyPKCE(verifier, challenge string) bool {
	if !ValidPKCEVerifier(verifier) || !ValidS256Challenge(challenge) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(expected)) == 1
}

func (s *NonHumanIdentityDelegationService) admittedAuthority(ctx context.Context, request *NonHumanIdentityAuthorization) (NonHumanIdentityDelegationAuthority, int64, error) {
	if request == nil {
		return NonHumanIdentityDelegationAuthority{}, 0, ErrNonHumanIdentityDelegationGrant
	}
	a, err := s.repo(ctx).NonHumanIdentityDelegationAuthority(ctx, request.OwnerID, request.NonHumanIdentityID, request.HumanSID, request.ClientID)
	if err != nil {
		return a, 0, err
	}
	if request.RevokedAtMs != 0 {
		return a, 0, ErrNonHumanIdentityDelegationGrant
	}
	if !a.Valid(request) || request.GrantExpiresAtMs <= s.auth.nowMs() {
		return a, 0, s.invalidate(ctx, request)
	}
	if err = s.auth.admitHuman(ctx, a.Owner, request.Product); err != nil {
		if isNonHumanIdentityDelegationAdmissionRefusal(err) {
			return a, 0, s.invalidate(ctx, request)
		}
		return a, 0, err
	}
	currentExpiry, err := s.grantExpiry(ctx, a.Owner, a.HumanSession)
	if err != nil {
		return a, 0, err
	}
	if !s.resourceConfigured(ctx, request.Resource) || currentExpiry <= s.auth.nowMs() {
		return a, 0, s.invalidate(ctx, request)
	}
	return a, currentExpiry, nil
}

// delegatedOwnerStanding is nonHumanIdentityOwnerStanding for a token a
// non-human identity gets outside a session: an owner who may not own a
// non-human identity is ErrPermissionDenied, and a managed owner out of
// standing in its tenant is refused as refuseManagedAccount refuses it.
func (s *AuthService) delegatedOwnerStanding(ctx context.Context, owner *User) error {
	err := s.nonHumanIdentityOwnerStanding(ctx, owner)
	if errors.Is(err, errNonHumanIdentityOwnerNotActive) {
		return ErrPermissionDenied
	}
	return err
}

// isNonHumanIdentityDelegationAdmissionRefusal reports whether err refuses the
// owner for good, which ends the grant. A managed owner whose standing could
// not be read is not refused for good: its grant stays for a retry.
func isNonHumanIdentityDelegationAdmissionRefusal(err error) bool {
	if isManagedStandingUnread(err) {
		return false
	}
	return errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted)
}

func (s *NonHumanIdentityDelegationService) invalidate(ctx context.Context, request *NonHumanIdentityAuthorization) error {
	if _, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()}); err != nil {
		return err
	}
	s.auditRevocation(ctx, request.OwnerID, request.ID)
	return ErrNonHumanIdentityDelegationGrant
}

func (s *NonHumanIdentityDelegationService) auditRevocation(ctx context.Context, owner, id string) {
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityDelegationRevoked, audit.WithActor(owner), audit.WithTarget(id), audit.WithSuccess(true))
}

func (s *NonHumanIdentityDelegationService) issue(ctx context.Context, request *NonHumanIdentityAuthorization, operation, presentedHash string) (*NonHumanIdentityDelegationTokens, error) {
	authority, currentExpiry, err := s.admittedAuthority(ctx, request)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	expires := managedTokenCapMs(s.auth.authPolicy(ctx), authority.Owner, now, min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.NonHumanIdentityDelegationAccessSeconds)*time.Second.Milliseconds()))
	if expires/time.Second.Milliseconds() <= now/time.Second.Milliseconds() {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	sid := request.SessionID
	if operation == NonHumanIdentityDelegationRedeem {
		sid = rand.Text()
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	claims := jwtpkg.DelegatedAccessClaims{Sub: request.NonHumanIdentityID, Kind: UserKindNonHuman, Actor: jwtpkg.DelegatedActor{Sub: request.OwnerID}, Issuer: s.auth.cfg.JWTIssuer, Project: s.auth.projectID(ctx), Audience: []string{request.Resource}, ClientID: request.ClientID, Scope: strings.Join(request.Scopes, " "), GrantID: request.ID, SID: sid, IssuedAt: now / time.Second.Milliseconds(), ExpiresAt: expires / time.Second.Milliseconds(), JWTID: rand.Text(), IsMinor: owner.IsMinor}
	token, err := s.signer.SignDelegatedAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	m := NonHumanIdentityDelegationMutation{Operation: operation, AtMs: now, AuthorityFingerprint: authority.Fingerprint(), SessionID: sid, ActivityIntervalMs: NonHumanIdentityDelegationActivityInterval.Milliseconds()}
	refresh := ""
	if slices.Contains(authority.Client.Registration.GrantTypes, OAuthGrantRefreshToken) {
		refresh = rand.Text()
		m.NextRefreshHash = nonHumanIdentityDelegationHash(refresh)
		m.RefreshExpiresAtMs = min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.NonHumanIdentityDelegationRefreshIdleSeconds)*time.Second.Milliseconds())
	}
	if operation == NonHumanIdentityDelegationRedeem {
		m.CodeHash = presentedHash
	} else {
		m.RefreshHash = presentedHash
	}
	if _, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, m); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityDelegationIssued, audit.WithActor(request.OwnerID), audit.WithTarget(request.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"non_human_identity_id": request.NonHumanIdentityID, "client_id": request.ClientID, "operation": operation}))
	lifetime := claims.ExpiresAt - claims.IssuedAt
	if lifetime <= 0 {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	return &NonHumanIdentityDelegationTokens{AccessToken: token, RefreshToken: refresh, ExpiresIn: uint64(lifetime), Scope: claims.Scope}, nil
}

func (s *NonHumanIdentityDelegationService) Redeem(ctx context.Context, client, redirect, resource, code, verifier string) (*NonHumanIdentityDelegationTokens, error) {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByCode(ctx, nonHumanIdentityDelegationHash(code))
	if err != nil {
		return nil, err
	}
	if request == nil || request.CodeUsedAtMs != 0 || request.CodeExpiresAtMs <= s.auth.nowMs() || request.ClientID != client || request.RedirectURI != redirect || request.Resource != resource || !VerifyPKCE(verifier, request.Challenge) {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	return s.issue(ctx, request, NonHumanIdentityDelegationRedeem, nonHumanIdentityDelegationHash(code))
}

func (s *NonHumanIdentityDelegationService) Refresh(ctx context.Context, client, resource, raw, scope string) (*NonHumanIdentityDelegationTokens, error) {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByRefresh(ctx, nonHumanIdentityDelegationHash(raw))
	if err != nil {
		return nil, err
	}
	if request == nil || request.ClientID != client || request.Resource != resource || (scope != "" && scope != strings.Join(request.Scopes, " ")) {
		return nil, ErrNonHumanIdentityDelegationGrant
	}
	return s.issue(ctx, request, NonHumanIdentityDelegationRotate, nonHumanIdentityDelegationHash(raw))
}

func (s *NonHumanIdentityDelegationService) Introspect(ctx context.Context, resource, raw string) (*NonHumanIdentityDelegationIntrospection, error) {
	inactive := &NonHumanIdentityDelegationIntrospection{}
	claims, valid := s.verifiedDelegatedClaims(ctx, resource, raw)
	if !valid {
		return inactive, nil
	}
	request, err := s.repo(ctx).GetNonHumanIdentityAuthorization(ctx, claims.GrantID)
	if err != nil {
		return nil, err
	}
	if request == nil || request.NonHumanIdentityID != claims.Sub || request.OwnerID != claims.Actor.Sub || request.ClientID != claims.ClientID || request.Resource != resource || request.SessionID != claims.SID || strings.Join(request.Scopes, " ") != claims.Scope || request.GrantExpiresAtMs/time.Second.Milliseconds() < claims.ExpiresAt {
		return inactive, nil
	}
	authority, _, err := s.admittedAuthority(ctx, request)
	if err != nil {
		if errors.Is(err, ErrNonHumanIdentityDelegationGrant) || errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted) {
			return inactive, nil
		}
		return nil, err
	}
	if _, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationValidate, AtMs: s.auth.nowMs(), AuthorityFingerprint: authority.Fingerprint()}); err != nil {
		if errors.Is(err, ErrNonHumanIdentityDelegationGrant) {
			return inactive, nil
		}
		return nil, err
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	actor := claims.Actor
	return &NonHumanIdentityDelegationIntrospection{Active: true, Subject: claims.Sub, Kind: claims.Kind, Actor: &actor, Issuer: claims.Issuer, Project: claims.Project, Audience: claims.Audience, ClientID: claims.ClientID, Scope: claims.Scope, GrantID: claims.GrantID, SID: claims.SID, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, IsMinor: owner.IsMinor}, nil
}

func (s *NonHumanIdentityDelegationService) List(ctx context.Context, human NonHumanIdentityDelegationHuman, after string, limit int) ([]*NonHumanIdentityAuthorization, error) {
	if _, err := s.human(ctx, human, false); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = defaultNonHumanIdentityDelegationListLimit
	}
	if limit < 1 || limit > MaxNonHumanIdentityDelegationListLimit || (after != "" && !validOAuthClientID(after)) {
		return nil, ErrInvalidArgument
	}
	return s.repo(ctx).ListNonHumanIdentityAuthorizations(ctx, human.UserID, after, limit)
}

func (s *NonHumanIdentityDelegationService) Revoke(ctx context.Context, human NonHumanIdentityDelegationHuman, id string) error {
	if !validOAuthClientID(id) {
		return ErrInvalidArgument
	}
	if _, err := s.human(ctx, human, false); err != nil {
		return err
	}
	_, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, id, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationRevoke, OwnerID: human.UserID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, human.UserID, id)
	}
	return err
}

func (s *NonHumanIdentityDelegationService) RevokeToken(ctx context.Context, client, raw string) error {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByRefresh(ctx, nonHumanIdentityDelegationHash(raw))
	if err != nil {
		return err
	}
	if request == nil {
		return nil
	}
	if request.ClientID != client {
		return nil
	}
	_, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityDelegationMutation{Operation: NonHumanIdentityDelegationRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, request.OwnerID, request.ID)
	}
	return err
}

func (s *AuthService) OAuthProtocolClient(ctx context.Context, id string) (*OAuthClient, error) {
	if !s.cfg.NonHumanIdentityDelegationEnabled {
		return nil, ErrNonHumanIdentityDelegationDisabled
	}
	client, err := s.repo(ctx).GetOAuthClient(ctx, id)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Kind != OAuthClientNativePublic || client.Registration.Disabled {
		return nil, ErrPermissionDenied
	}
	return client, nil
}

func (s *NonHumanIdentityDelegationService) verifiedDelegatedClaims(ctx context.Context, resource, raw string) (*jwtpkg.DelegatedAccessClaims, bool) {
	claims, err := jwtpkg.VerifyDelegatedAccessToken(raw, s.auth.signer, s.auth.cfg.JWTIssuer, s.auth.projectID(ctx), resource)
	return claims, err == nil
}
