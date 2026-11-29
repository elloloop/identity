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

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

const (
	maxNonHumanIdentityOAuthStateBytes    = 1024
	MaxNonHumanIdentityOAuthListLimit     = 100
	defaultNonHumanIdentityOAuthListLimit = 50
	nonHumanIdentityOAuthChoicePage       = 50
	minPKCEVerifierBytes       = 43
	maxPKCEVerifierBytes       = 128
)

var (
	ErrNonHumanIdentityOAuthReauthenticationRequired = errors.New("reauthentication_required: sign in again to manage delegated access")
	ErrNonHumanIdentityOAuthDisabled                 = errors.New("delegated OAuth is disabled")
)

type (
	// NonHumanIdentityOAuthHuman is the person behind a delegated-access call:
	// their account and what their verified access token says about the
	// session.
	NonHumanIdentityOAuthHuman struct {
		UserID string
		SignIn SessionSignIn
	}
	NonHumanIdentityOAuthStart struct {
		ClientID    string
		RedirectURI string
		Resource    string
		Scopes      []string
		Challenge   string
		State       string
	}
	NonHumanIdentityOAuthConsent struct {
		Request          *NonHumanIdentityAuthorization
		ClientName       string
		NonHumanIdentities           []*User
		NextNonHumanIdentityOffset  int32
		GrantExpiresAtMs int64
	}
	NonHumanIdentityOAuthTokens struct {
		AccessToken  string
		RefreshToken string
		ExpiresIn    uint64
		Scope        string
	}
	NonHumanIdentityOAuthIntrospection struct {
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

type NonHumanIdentityOAuthService struct {
	auth      *AuthService
	base      Repository
	resources []config.NonHumanIdentityOAuthResourceCredential
	signer    jwtpkg.DelegatedSigner
}

func NewNonHumanIdentityOAuthService(auth *AuthService, repo Repository) (*NonHumanIdentityOAuthService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.NonHumanIdentityOAuthEnabled {
		return nil, ErrNonHumanIdentityOAuthDisabled
	}
	if err := auth.cfg.ValidateNonHumanIdentityOAuth(); err != nil {
		return nil, err
	}
	if _, ok := repo.(NonHumanIdentityOAuthRepository); !ok {
		return nil, errors.New("delegated OAuth requires a supported durable repository")
	}
	if auth.cfg.NonHumanIdentityMachineEnabled {
		if _, ok := repo.(NonHumanIdentityMachineRepository); !ok {
			return nil, errors.New("durable machine access requires a supported repository")
		}
	}
	signer, ok := auth.signer.(jwtpkg.DelegatedSigner)
	if !ok {
		return nil, errors.New("delegated OAuth requires a signer with the at+jwt profile")
	}
	resources, err := auth.cfg.NonHumanIdentityOAuthCredentials()
	if err != nil {
		return nil, err
	}
	return &NonHumanIdentityOAuthService{auth: auth, base: repo, resources: resources, signer: signer}, nil
}

func (s *NonHumanIdentityOAuthService) repo(ctx context.Context) NonHumanIdentityOAuthRepository {
	return s.base.WithProject(s.auth.projectID(ctx)).(NonHumanIdentityOAuthRepository)
}

func nonHumanIdentityOAuthHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *NonHumanIdentityOAuthService) resourceConfigured(ctx context.Context, resource string) bool {
	for _, r := range s.resources {
		if r.ProjectID == s.auth.projectID(ctx) && r.Resource == resource {
			return true
		}
	}
	return false
}

func (s *NonHumanIdentityOAuthService) AuthenticateResource(ctx context.Context, id, secret string) (string, error) {
	digest := sha256.Sum256([]byte(secret))
	var expected [sha256.Size]byte
	resource := ""
	for _, r := range s.resources {
		if r.ID == id && r.ProjectID == s.auth.projectID(ctx) {
			encoded, _ := hex.DecodeString(r.SecretSHA256)
			copy(expected[:], encoded)
			resource = r.Resource
			break
		}
	}
	if subtle.ConstantTimeCompare(digest[:], expected[:]) != 1 || resource == "" {
		return "", ErrUnauthenticated
	}
	return resource, nil
}

func (s *NonHumanIdentityOAuthService) Start(ctx context.Context, input NonHumanIdentityOAuthStart) (*NonHumanIdentityAuthorization, error) {
	if slices.Contains(input.Scopes, "openid") || input.State == "" || len(input.State) > maxNonHumanIdentityOAuthStateBytes || !ValidS256Challenge(input.Challenge) || !s.resourceConfigured(ctx, input.Resource) {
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
	request := &NonHumanIdentityAuthorization{ID: rand.Text(), ClientID: client.ID, ClientRevision: client.Revision, RedirectURI: input.RedirectURI, State: input.State, Resource: input.Resource, Product: product, Scopes: slices.Clone(input.Scopes), Challenge: input.Challenge, CreatedAtMs: now, ExpiresAtMs: now + config.NonHumanIdentityOAuthRequestLifetime.Milliseconds(), Decision: NonHumanIdentityAuthorizationPending, Revision: 1}
	if err = s.repo(ctx).CreateNonHumanIdentityAuthorization(ctx, request); err != nil {
		return nil, err
	}
	return request, nil
}

// human is delegatingPerson read from this service's store.
func (s *NonHumanIdentityOAuthService) human(ctx context.Context, human NonHumanIdentityOAuthHuman, grants bool) (*User, error) {
	return s.auth.delegatingPerson(ctx, s.base.WithProject(s.auth.projectID(ctx)), human, grants)
}

// delegatingPerson resolves the person behind a call about what a non-human
// identity may do outside a session, reading their account and their session
// from accounts, a store of the request's project that no session cache
// fronts. grants is whether the call grants, or decides whether to grant,
// authority that outlasts the session (a delegation, a machine, the non-human
// identities a machine acts as, a non-human identity key's approval): such a
// call needs a recent sign-in, and is refused to a session a recovery hold
// binds or whose recovery email is gone (refuseHeldSession).
func (s *AuthService) delegatingPerson(ctx context.Context, accounts Repository, human NonHumanIdentityOAuthHuman, grants bool) (*User, error) {
	if human.UserID == "" || human.SignIn.SessionID == "" {
		return nil, ErrNonHumanIdentityOAuthReauthenticationRequired
	}
	if grants {
		age := s.nowMs()/1000 - human.SignIn.AuthTimeSec
		if human.SignIn.AuthTimeSec <= 0 || age < -int64(authTimeClockSkew.Seconds()) || age > int64(config.NonHumanIdentityOAuthRecentSignIn.Seconds()) {
			return nil, ErrNonHumanIdentityOAuthReauthenticationRequired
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
		return nil, ErrNonHumanIdentityOAuthReauthenticationRequired
	}
	return user, nil
}

// admitNonHumanIdentityOwner is the one rule for whether owner may stand
// behind a token a non-human identity gets outside a session, now: a delegated
// grant, a machine's exchange, a non-human identity key's. It is the owner's
// whole admission to the project, as a sign-in would judge it: standing
// (delegatedOwnerStanding), a verified email and identity where the deployment
// requires them, a date of birth where the project does, the project's access
// mode and deny layer, and product's age gate. Every issue runs it, so a
// change to any of them ends the tokens at the next one.
func (s *AuthService) admitNonHumanIdentityOwner(ctx context.Context, owner *User, product string) error {
	var err error
	ctx, err = s.activeProjectPolicyContext(ctx)
	if err != nil {
		return err
	}
	if err := s.delegatedOwnerStanding(ctx, owner); err != nil {
		return err
	}
	if s.needsEmailVerification(owner) {
		return ErrEmailVerificationRequired
	}
	if s.cfg.IDVRequired && !owner.IDVVerified {
		return ErrIDVRequired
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

func (s *NonHumanIdentityOAuthService) grantExpiry(ctx context.Context, user *User, session *SessionRecord) (int64, error) {
	expiry := min(s.auth.nowMs()+int64(s.auth.cfg.NonHumanIdentityOAuthConsentSeconds)*time.Second.Milliseconds(), session.CreatedAtMs+int64(s.auth.cfg.RefreshExpirySeconds)*time.Second.Milliseconds())
	_, policy, err := s.auth.governance.resolvePolicy(ctx, s.auth.projectID(ctx), s.auth.logger, user.Email)
	if err != nil {
		return 0, err
	}
	if policy != nil {
		if policy.SessionAbsoluteTimeoutSeconds > 0 {
			expiry = min(expiry, session.CreatedAtMs+policy.SessionAbsoluteTimeoutSeconds*time.Second.Milliseconds())
		}
		// A delegated grant cannot keep its source human session active. Its
		// idle-policy bound remains anchored to the original session start.
		if policy.SessionIdleTimeoutSeconds > 0 {
			expiry = min(expiry, session.CreatedAtMs+policy.SessionIdleTimeoutSeconds*time.Second.Milliseconds())
		}
	}
	return expiry, nil
}

func (s *NonHumanIdentityOAuthService) GetConsent(ctx context.Context, human NonHumanIdentityOAuthHuman, id string, nonHumanIdentityOffset int) (*NonHumanIdentityOAuthConsent, error) {
	owner, err := s.human(ctx, human, true)
	if err != nil {
		return nil, err
	}
	if !validOAuthClientID(id) || nonHumanIdentityOffset < 0 || nonHumanIdentityOffset > math.MaxInt32-nonHumanIdentityOAuthChoicePage {
		return nil, ErrInvalidArgument
	}
	request, err := s.repo(ctx).GetNonHumanIdentityAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if request == nil || request.Decision != NonHumanIdentityAuthorizationPending || request.ExpiresAtMs <= s.auth.nowMs() || request.RevokedAtMs != 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	if err = s.auth.admitNonHumanIdentityOwner(ctx, owner, request.Product); err != nil {
		return nil, err
	}
	client, err := s.auth.repo(ctx).GetOAuthClient(ctx, request.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Revision != request.ClientRevision || client.ValidateOAuthRequest(request.RedirectURI, request.Resource, request.Scopes, OAuthGrantAuthorizationCode) != nil {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	choices, err := s.auth.repo(ctx).ListUsers(ctx, UserListFilter{IncludeNonHumanIdentities: true, OwnerUserID: owner.ID, Offset: nonHumanIdentityOffset, Limit: nonHumanIdentityOAuthChoicePage})
	if err != nil {
		return nil, err
	}
	out := &NonHumanIdentityOAuthConsent{Request: request, ClientName: client.Registration.Name, NextNonHumanIdentityOffset: -1}
	for _, nonHumanIdentity := range choices {
		if nonHumanIdentity.IsNonHumanIdentity() && isActiveStatus(nonHumanIdentity.Status) {
			out.NonHumanIdentities = append(out.NonHumanIdentities, nonHumanIdentity)
		}
	}
	if len(choices) == nonHumanIdentityOAuthChoicePage {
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
		return nil, ErrNonHumanIdentityOAuthReauthenticationRequired
	}
	out.GrantExpiresAtMs, err = s.grantExpiry(ctx, owner, session)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *NonHumanIdentityOAuthService) Decide(ctx context.Context, human NonHumanIdentityOAuthHuman, id string, revision int64, approve bool, nonHumanIdentityID string) (string, error) {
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
		return "", ErrNonHumanIdentityOAuthGrant
	}
	if !approve {
		nonHumanIdentityID = ""
	}
	authority, err := s.repo(ctx).NonHumanIdentityOAuthAuthority(ctx, human.UserID, nonHumanIdentityID, human.SignIn.SessionID, request.ClientID)
	if err != nil {
		return "", err
	}
	op := NonHumanIdentityOAuthDeny
	code := ""
	now := s.auth.nowMs()
	m := NonHumanIdentityOAuthMutation{Operation: op, AtMs: now, ExpectedRevision: revision, OwnerID: human.UserID, NonHumanIdentityID: nonHumanIdentityID, HumanSID: human.SignIn.SessionID, AuthorityFingerprint: authority.Fingerprint()}
	if approve {
		candidate := request.Clone()
		candidate.OwnerID = human.UserID
		candidate.NonHumanIdentityID = nonHumanIdentityID
		candidate.HumanSID = human.SignIn.SessionID
		if !authority.Valid(candidate) {
			return "", ErrPermissionDenied
		}
		if err = s.auth.admitNonHumanIdentityOwner(ctx, authority.Owner, request.Product); err != nil {
			return "", err
		}
		code = rand.Text()
		m.Operation = NonHumanIdentityOAuthApprove
		m.CodeHash = nonHumanIdentityOAuthHash(code)
		m.CodeExpiresAtMs = min(request.ExpiresAtMs, now+config.NonHumanIdentityOAuthCodeLifetime.Milliseconds())
		m.GrantExpiresAtMs, err = s.grantExpiry(ctx, authority.Owner, authority.HumanSession)
		if err != nil {
			return "", err
		}
	}
	decided, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, id, m)
	if err != nil {
		return "", err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityOAuthConsent, audit.WithActor(human.UserID), audit.WithTarget(decided.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"approved": approve, "non_human_identity_id": decided.NonHumanIdentityID, "client_id": decided.ClientID}))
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

func VerifyNonHumanIdentityPKCE(verifier, challenge string) bool {
	if !ValidPKCEVerifier(verifier) || !ValidS256Challenge(challenge) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(expected)) == 1
}

func (s *NonHumanIdentityOAuthService) admittedAuthority(ctx context.Context, request *NonHumanIdentityAuthorization) (NonHumanIdentityOAuthAuthority, int64, error) {
	if request == nil {
		return NonHumanIdentityOAuthAuthority{}, 0, ErrNonHumanIdentityOAuthGrant
	}
	var a NonHumanIdentityOAuthAuthority
	var err error
	if request.MachineID != "" {
		repo, repoErr := s.machineRepo(ctx)
		if repoErr != nil {
			return a, 0, repoErr
		}
		a, err = repo.NonHumanIdentityMachineAuthority(ctx, request.MachineID, request.NonHumanIdentityID)
	} else {
		a, err = s.repo(ctx).NonHumanIdentityOAuthAuthority(ctx, request.OwnerID, request.NonHumanIdentityID, request.HumanSID, request.ClientID)
	}
	if err != nil {
		return a, 0, err
	}
	if request.RevokedAtMs != 0 {
		return a, 0, ErrNonHumanIdentityOAuthGrant
	}
	if !a.Valid(request) || (request.MachineID == "" && request.GrantExpiresAtMs <= s.auth.nowMs()) {
		return a, 0, s.invalidate(ctx, request)
	}
	if err = s.auth.admitNonHumanIdentityOwner(ctx, a.Owner, request.Product); err != nil {
		if isNonHumanIdentityOAuthAdmissionRefusal(err) {
			if request.MachineID != "" {
				return a, 0, s.invalidateMachine(ctx, a.Machine)
			}
			return a, 0, s.invalidate(ctx, request)
		}
		return a, 0, err
	}
	if request.MachineID != "" {
		if !s.resourceConfigured(ctx, request.Resource) {
			return a, 0, s.invalidateMachine(ctx, a.Machine)
		}
		return a, s.auth.nowMs() + int64(s.auth.cfg.NonHumanIdentityOAuthAccessSeconds)*1000, nil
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

// isNonHumanIdentityOAuthAdmissionRefusal reports whether err refuses the
// owner for good, which ends the grant or machine. A managed owner whose
// standing could not be read is not refused for good: its grant stays for a
// retry.
func isNonHumanIdentityOAuthAdmissionRefusal(err error) bool {
	if isManagedStandingUnread(err) {
		return false
	}
	return errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted)
}

func (s *NonHumanIdentityOAuthService) invalidate(ctx context.Context, request *NonHumanIdentityAuthorization) error {
	if _, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()}); err != nil {
		return err
	}
	s.auditRevocation(ctx, request.OwnerID, request.ID)
	return ErrNonHumanIdentityOAuthGrant
}

func (s *NonHumanIdentityOAuthService) auditRevocation(ctx context.Context, owner, id string) {
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityOAuthRevoked, audit.WithActor(owner), audit.WithTarget(id), audit.WithSuccess(true))
}

func (s *NonHumanIdentityOAuthService) issue(ctx context.Context, request *NonHumanIdentityAuthorization, operation, presentedHash string) (*NonHumanIdentityOAuthTokens, error) {
	authority, currentExpiry, err := s.admittedAuthority(ctx, request)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	expires := managedTokenCapMs(s.auth.cfg, authority.Owner, now, min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.NonHumanIdentityOAuthAccessSeconds)*time.Second.Milliseconds()))
	if expires/time.Second.Milliseconds() <= now/time.Second.Milliseconds() {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	sid := request.SessionID
	if operation == NonHumanIdentityOAuthRedeem {
		sid = rand.Text()
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	claims := jwtpkg.DelegatedAccessClaims{Sub: request.NonHumanIdentityID, Kind: UserKindNonHuman, Actor: jwtpkg.DelegatedActor{Sub: request.OwnerID}, Issuer: s.auth.cfg.JWTIssuer, Project: s.auth.projectID(ctx), Audience: []string{request.Resource}, ClientID: request.ClientID, Scope: strings.Join(request.Scopes, " "), GrantID: request.ID, SID: sid, IssuedAt: now / time.Second.Milliseconds(), ExpiresAt: expires / time.Second.Milliseconds(), JWTID: rand.Text(), IsMinor: owner.IsMinor}
	token, err := s.signer.SignDelegatedAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	m := NonHumanIdentityOAuthMutation{Operation: operation, AtMs: now, AuthorityFingerprint: authority.Fingerprint(), SessionID: sid}
	refresh := ""
	if slices.Contains(authority.Client.Registration.GrantTypes, OAuthGrantRefreshToken) {
		refresh = rand.Text()
		m.NextRefreshHash = nonHumanIdentityOAuthHash(refresh)
		m.RefreshExpiresAtMs = min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.NonHumanIdentityOAuthRefreshIdleSeconds)*time.Second.Milliseconds())
	}
	if operation == NonHumanIdentityOAuthRedeem {
		m.CodeHash = presentedHash
	} else {
		m.RefreshHash = presentedHash
	}
	if _, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, m); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityOAuthIssued, audit.WithActor(request.OwnerID), audit.WithTarget(request.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"non_human_identity_id": request.NonHumanIdentityID, "client_id": request.ClientID, "operation": operation}))
	lifetime := claims.ExpiresAt - claims.IssuedAt
	if lifetime <= 0 {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	return &NonHumanIdentityOAuthTokens{AccessToken: token, RefreshToken: refresh, ExpiresIn: uint64(lifetime), Scope: claims.Scope}, nil
}

func (s *NonHumanIdentityOAuthService) Redeem(ctx context.Context, client, redirect, resource, code, verifier string) (*NonHumanIdentityOAuthTokens, error) {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByCode(ctx, nonHumanIdentityOAuthHash(code))
	if err != nil {
		return nil, err
	}
	if request == nil || request.CodeUsedAtMs != 0 || request.CodeExpiresAtMs <= s.auth.nowMs() || request.ClientID != client || request.RedirectURI != redirect || request.Resource != resource || !VerifyNonHumanIdentityPKCE(verifier, request.Challenge) {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	return s.issue(ctx, request, NonHumanIdentityOAuthRedeem, nonHumanIdentityOAuthHash(code))
}

func (s *NonHumanIdentityOAuthService) Refresh(ctx context.Context, client, resource, raw, scope string) (*NonHumanIdentityOAuthTokens, error) {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByRefresh(ctx, nonHumanIdentityOAuthHash(raw))
	if err != nil {
		return nil, err
	}
	if request == nil || request.ClientID != client || request.Resource != resource || (scope != "" && scope != strings.Join(request.Scopes, " ")) {
		return nil, ErrNonHumanIdentityOAuthGrant
	}
	return s.issue(ctx, request, NonHumanIdentityOAuthRotate, nonHumanIdentityOAuthHash(raw))
}

func (s *NonHumanIdentityOAuthService) Introspect(ctx context.Context, resource, raw string) (*NonHumanIdentityOAuthIntrospection, error) {
	inactive := &NonHumanIdentityOAuthIntrospection{}
	claims, valid := s.verifiedDelegatedClaims(ctx, resource, raw)
	if !valid {
		return inactive, nil
	}
	request, err := s.repo(ctx).GetNonHumanIdentityAuthorization(ctx, claims.GrantID)
	if err != nil {
		return nil, err
	}
	if request == nil || request.NonHumanIdentityID != claims.Sub || request.OwnerID != claims.Actor.Sub || request.ClientID != claims.ClientID || request.Resource != resource || request.SessionID != claims.SID || strings.Join(request.Scopes, " ") != claims.Scope || (request.MachineID == "" && request.GrantExpiresAtMs/time.Second.Milliseconds() < claims.ExpiresAt) {
		return inactive, nil
	}
	authority, _, err := s.admittedAuthority(ctx, request)
	if err != nil {
		if errors.Is(err, ErrNonHumanIdentityOAuthGrant) || errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted) {
			return inactive, nil
		}
		return nil, err
	}
	if _, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthValidate, AtMs: s.auth.nowMs(), AuthorityFingerprint: authority.Fingerprint()}); err != nil {
		if errors.Is(err, ErrNonHumanIdentityOAuthGrant) {
			return inactive, nil
		}
		return nil, err
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	actor := claims.Actor
	return &NonHumanIdentityOAuthIntrospection{Active: true, Subject: claims.Sub, Kind: claims.Kind, Actor: &actor, Issuer: claims.Issuer, Project: claims.Project, Audience: claims.Audience, ClientID: claims.ClientID, Scope: claims.Scope, GrantID: claims.GrantID, SID: claims.SID, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, IsMinor: owner.IsMinor}, nil
}

func (s *NonHumanIdentityOAuthService) List(ctx context.Context, human NonHumanIdentityOAuthHuman, after string, limit int) ([]*NonHumanIdentityAuthorization, error) {
	if _, err := s.human(ctx, human, false); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = defaultNonHumanIdentityOAuthListLimit
	}
	if limit < 1 || limit > MaxNonHumanIdentityOAuthListLimit || (after != "" && !validOAuthClientID(after)) {
		return nil, ErrInvalidArgument
	}
	return s.repo(ctx).ListNonHumanIdentityAuthorizations(ctx, human.UserID, after, limit)
}

func (s *NonHumanIdentityOAuthService) Revoke(ctx context.Context, human NonHumanIdentityOAuthHuman, id string) error {
	if !validOAuthClientID(id) {
		return ErrInvalidArgument
	}
	if _, err := s.human(ctx, human, false); err != nil {
		return err
	}
	_, err := s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, id, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthRevoke, OwnerID: human.UserID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, human.UserID, id)
	}
	return err
}

func (s *NonHumanIdentityOAuthService) RevokeToken(ctx context.Context, client, raw string) error {
	request, err := s.repo(ctx).FindNonHumanIdentityAuthorizationByRefresh(ctx, nonHumanIdentityOAuthHash(raw))
	if err != nil {
		return err
	}
	if request == nil {
		return nil
	}
	if request.ClientID != client {
		return nil
	}
	_, err = s.repo(ctx).MutateNonHumanIdentityAuthorization(ctx, request.ID, NonHumanIdentityOAuthMutation{Operation: NonHumanIdentityOAuthRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, request.OwnerID, request.ID)
	}
	return err
}

func (s *AuthService) OAuthProtocolClient(ctx context.Context, id string) (*OAuthClient, error) {
	if !s.cfg.NonHumanIdentityOAuthEnabled {
		return nil, ErrNonHumanIdentityOAuthDisabled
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

func (s *NonHumanIdentityOAuthService) verifiedDelegatedClaims(ctx context.Context, resource, raw string) (*jwtpkg.DelegatedAccessClaims, bool) {
	claims, err := jwtpkg.VerifyDelegatedAccessToken(raw, s.auth.signer, s.auth.cfg.JWTIssuer, s.auth.projectID(ctx), resource)
	return claims, err == nil
}
