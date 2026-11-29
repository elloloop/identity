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
	maxAgentOAuthStateBytes    = 1024
	MaxAgentOAuthListLimit     = 100
	defaultAgentOAuthListLimit = 50
	agentOAuthChoicePage       = 50
	minPKCEVerifierBytes       = 43
	maxPKCEVerifierBytes       = 128
)

var (
	ErrAgentOAuthReauthenticationRequired = errors.New("reauthentication_required: sign in again to manage delegated access")
	ErrAgentOAuthDisabled                 = errors.New("delegated OAuth is disabled")
)

type (
	// AgentOAuthHuman is the person behind a delegated-access call: their
	// account and what their verified access token says about the session.
	AgentOAuthHuman struct {
		UserID string
		SignIn SessionSignIn
	}
	AgentOAuthStart struct {
		ClientID    string
		RedirectURI string
		Resource    string
		Scopes      []string
		Challenge   string
		State       string
	}
	AgentOAuthConsent struct {
		Request          *AgentAuthorization
		ClientName       string
		Agents           []*User
		NextAgentOffset  int32
		GrantExpiresAtMs int64
	}
	AgentOAuthTokens struct {
		AccessToken  string
		RefreshToken string
		ExpiresIn    uint64
		Scope        string
	}
	AgentOAuthIntrospection struct {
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

type AgentOAuthService struct {
	auth      *AuthService
	base      Repository
	resources []config.AgentOAuthResourceCredential
	signer    jwtpkg.DelegatedSigner
}

func NewAgentOAuthService(auth *AuthService, repo Repository) (*AgentOAuthService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.AgentOAuthEnabled {
		return nil, ErrAgentOAuthDisabled
	}
	if err := auth.cfg.ValidateAgentOAuth(); err != nil {
		return nil, err
	}
	if _, ok := repo.(AgentOAuthRepository); !ok {
		return nil, errors.New("delegated OAuth requires a supported durable repository")
	}
	if auth.cfg.AgentMachineEnabled {
		if _, ok := repo.(AgentMachineRepository); !ok {
			return nil, errors.New("durable machine access requires a supported repository")
		}
	}
	signer, ok := auth.signer.(jwtpkg.DelegatedSigner)
	if !ok {
		return nil, errors.New("delegated OAuth requires a signer with the at+jwt profile")
	}
	resources, err := auth.cfg.AgentOAuthCredentials()
	if err != nil {
		return nil, err
	}
	return &AgentOAuthService{auth: auth, base: repo, resources: resources, signer: signer}, nil
}

func (s *AgentOAuthService) repo(ctx context.Context) AgentOAuthRepository {
	return s.base.WithProject(s.auth.projectID(ctx)).(AgentOAuthRepository)
}

func agentOAuthHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *AgentOAuthService) resourceConfigured(ctx context.Context, resource string) bool {
	for _, r := range s.resources {
		if r.ProjectID == s.auth.projectID(ctx) && r.Resource == resource {
			return true
		}
	}
	return false
}

func (s *AgentOAuthService) AuthenticateResource(ctx context.Context, id, secret string) (string, error) {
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

func (s *AgentOAuthService) Start(ctx context.Context, input AgentOAuthStart) (*AgentAuthorization, error) {
	if slices.Contains(input.Scopes, "openid") || input.State == "" || len(input.State) > maxAgentOAuthStateBytes || !ValidS256Challenge(input.Challenge) || !s.resourceConfigured(ctx, input.Resource) {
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
	request := &AgentAuthorization{ID: rand.Text(), ClientID: client.ID, ClientRevision: client.Revision, RedirectURI: input.RedirectURI, State: input.State, Resource: input.Resource, Product: product, Scopes: slices.Clone(input.Scopes), Challenge: input.Challenge, CreatedAtMs: now, ExpiresAtMs: now + config.AgentOAuthRequestLifetime.Milliseconds(), Decision: AgentAuthorizationPending, Revision: 1}
	if err = s.repo(ctx).CreateAgentAuthorization(ctx, request); err != nil {
		return nil, err
	}
	return request, nil
}

// human is delegatingPerson read from this service's store.
func (s *AgentOAuthService) human(ctx context.Context, human AgentOAuthHuman, grants bool) (*User, error) {
	return s.auth.delegatingPerson(ctx, s.base.WithProject(s.auth.projectID(ctx)), human, grants)
}

// delegatingPerson resolves the person behind a call about what an agent may
// do outside a session, reading their account and their session from
// accounts, a store of the request's project that no session cache fronts.
// grants is whether the call grants, or decides whether to grant, authority
// that outlasts the session (a delegation, a machine, the agents a machine
// acts as, a non-human identity key's approval): such a call needs a recent
// sign-in, and is refused to a session a recovery hold binds or whose
// recovery email is gone (refuseHeldSession).
func (s *AuthService) delegatingPerson(ctx context.Context, accounts Repository, human AgentOAuthHuman, grants bool) (*User, error) {
	if human.UserID == "" || human.SignIn.SessionID == "" {
		return nil, ErrAgentOAuthReauthenticationRequired
	}
	if grants {
		age := s.nowMs()/1000 - human.SignIn.AuthTimeSec
		if human.SignIn.AuthTimeSec <= 0 || age < -int64(authTimeClockSkew.Seconds()) || age > int64(config.AgentOAuthRecentSignIn.Seconds()) {
			return nil, ErrAgentOAuthReauthenticationRequired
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
		return nil, ErrAgentOAuthReauthenticationRequired
	}
	return user, nil
}

// admitAgentOwner is the one rule for whether owner may stand behind a token
// an agent gets outside a session, now: a delegated grant, a machine's
// exchange, a non-human identity key's. It is the owner's whole admission to
// the project, as a sign-in would judge it: standing
// (delegatedOwnerStanding), a verified email and identity where the
// deployment requires them, a date of birth where the project does, the
// project's access mode and deny layer, and product's age gate. Every issue
// runs it, so a change to any of them ends the tokens at the next one.
func (s *AuthService) admitAgentOwner(ctx context.Context, owner *User, product string) error {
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

func (s *AgentOAuthService) grantExpiry(ctx context.Context, user *User, session *SessionRecord) (int64, error) {
	expiry := min(s.auth.nowMs()+int64(s.auth.cfg.AgentOAuthConsentSeconds)*time.Second.Milliseconds(), session.CreatedAtMs+int64(s.auth.cfg.RefreshExpirySeconds)*time.Second.Milliseconds())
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

func (s *AgentOAuthService) GetConsent(ctx context.Context, human AgentOAuthHuman, id string, agentOffset int) (*AgentOAuthConsent, error) {
	owner, err := s.human(ctx, human, true)
	if err != nil {
		return nil, err
	}
	if !validOAuthClientID(id) || agentOffset < 0 || agentOffset > math.MaxInt32-agentOAuthChoicePage {
		return nil, ErrInvalidArgument
	}
	request, err := s.repo(ctx).GetAgentAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	if request == nil || request.Decision != AgentAuthorizationPending || request.ExpiresAtMs <= s.auth.nowMs() || request.RevokedAtMs != 0 {
		return nil, ErrAgentOAuthGrant
	}
	if err = s.auth.admitAgentOwner(ctx, owner, request.Product); err != nil {
		return nil, err
	}
	client, err := s.auth.repo(ctx).GetOAuthClient(ctx, request.ClientID)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Revision != request.ClientRevision || client.ValidateOAuthRequest(request.RedirectURI, request.Resource, request.Scopes, OAuthGrantAuthorizationCode) != nil {
		return nil, ErrAgentOAuthGrant
	}
	choices, err := s.auth.repo(ctx).ListUsers(ctx, UserListFilter{IncludeAgents: true, OwnerUserID: owner.ID, Offset: agentOffset, Limit: agentOAuthChoicePage})
	if err != nil {
		return nil, err
	}
	out := &AgentOAuthConsent{Request: request, ClientName: client.Registration.Name, NextAgentOffset: -1}
	for _, agent := range choices {
		if agent.IsAgent() && isActiveStatus(agent.Status) {
			out.Agents = append(out.Agents, agent)
		}
	}
	if len(choices) == agentOAuthChoicePage {
		nextOffset := int64(agentOffset) + int64(len(choices))
		if nextOffset > math.MaxInt32 || nextOffset < 0 {
			return nil, ErrInvalidArgument
		}
		out.NextAgentOffset = int32(nextOffset)
	}
	session, err := s.base.WithProject(s.auth.projectID(ctx)).GetSessionBySid(ctx, human.SignIn.SessionID)
	if err != nil {
		return nil, err
	}
	if session == nil || session.RevokedAtMs != 0 {
		return nil, ErrAgentOAuthReauthenticationRequired
	}
	out.GrantExpiresAtMs, err = s.grantExpiry(ctx, owner, session)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *AgentOAuthService) Decide(ctx context.Context, human AgentOAuthHuman, id string, revision int64, approve bool, agentID string) (string, error) {
	if !validOAuthClientID(id) || revision < 1 || (approve && !validOAuthClientID(agentID)) {
		return "", ErrInvalidArgument
	}
	if _, err := s.human(ctx, human, true); err != nil {
		return "", err
	}
	request, err := s.repo(ctx).GetAgentAuthorization(ctx, id)
	if err != nil {
		return "", err
	}
	if request == nil {
		return "", ErrAgentOAuthGrant
	}
	if !approve {
		agentID = ""
	}
	authority, err := s.repo(ctx).AgentOAuthAuthority(ctx, human.UserID, agentID, human.SignIn.SessionID, request.ClientID)
	if err != nil {
		return "", err
	}
	op := AgentOAuthDeny
	code := ""
	now := s.auth.nowMs()
	m := AgentOAuthMutation{Operation: op, AtMs: now, ExpectedRevision: revision, OwnerID: human.UserID, AgentID: agentID, HumanSID: human.SignIn.SessionID, AuthorityFingerprint: authority.Fingerprint()}
	if approve {
		candidate := request.Clone()
		candidate.OwnerID = human.UserID
		candidate.AgentID = agentID
		candidate.HumanSID = human.SignIn.SessionID
		if !authority.Valid(candidate) {
			return "", ErrPermissionDenied
		}
		if err = s.auth.admitAgentOwner(ctx, authority.Owner, request.Product); err != nil {
			return "", err
		}
		code = rand.Text()
		m.Operation = AgentOAuthApprove
		m.CodeHash = agentOAuthHash(code)
		m.CodeExpiresAtMs = min(request.ExpiresAtMs, now+config.AgentOAuthCodeLifetime.Milliseconds())
		m.GrantExpiresAtMs, err = s.grantExpiry(ctx, authority.Owner, authority.HumanSession)
		if err != nil {
			return "", err
		}
	}
	decided, err := s.repo(ctx).MutateAgentAuthorization(ctx, id, m)
	if err != nil {
		return "", err
	}
	s.auth.audit.Log(ctx, audit.EventAgentOAuthConsent, audit.WithActor(human.UserID), audit.WithTarget(decided.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"approved": approve, "agent_id": decided.AgentID, "client_id": decided.ClientID}))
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

func VerifyAgentPKCE(verifier, challenge string) bool {
	if !ValidPKCEVerifier(verifier) || !ValidS256Challenge(challenge) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(expected)) == 1
}

func (s *AgentOAuthService) admittedAuthority(ctx context.Context, request *AgentAuthorization) (AgentOAuthAuthority, int64, error) {
	if request == nil {
		return AgentOAuthAuthority{}, 0, ErrAgentOAuthGrant
	}
	var a AgentOAuthAuthority
	var err error
	if request.MachineID != "" {
		repo, repoErr := s.machineRepo(ctx)
		if repoErr != nil {
			return a, 0, repoErr
		}
		a, err = repo.AgentMachineAuthority(ctx, request.MachineID, request.AgentID)
	} else {
		a, err = s.repo(ctx).AgentOAuthAuthority(ctx, request.OwnerID, request.AgentID, request.HumanSID, request.ClientID)
	}
	if err != nil {
		return a, 0, err
	}
	if request.RevokedAtMs != 0 {
		return a, 0, ErrAgentOAuthGrant
	}
	if !a.Valid(request) || (request.MachineID == "" && request.GrantExpiresAtMs <= s.auth.nowMs()) {
		return a, 0, s.invalidate(ctx, request)
	}
	if err = s.auth.admitAgentOwner(ctx, a.Owner, request.Product); err != nil {
		if isAgentOAuthAdmissionRefusal(err) {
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
		return a, s.auth.nowMs() + int64(s.auth.cfg.AgentOAuthAccessSeconds)*1000, nil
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

// delegatedOwnerStanding is agentOwnerStanding for a token an agent gets
// outside a session: an owner who may not own an agent is
// ErrPermissionDenied, and a managed owner out of standing in its tenant is
// refused as refuseManagedAccount refuses it.
func (s *AuthService) delegatedOwnerStanding(ctx context.Context, owner *User) error {
	err := s.agentOwnerStanding(ctx, owner)
	if errors.Is(err, errAgentOwnerNotActive) {
		return ErrPermissionDenied
	}
	return err
}

// isAgentOAuthAdmissionRefusal reports whether err refuses the owner for
// good, which ends the grant or machine. A managed owner whose standing
// could not be read is not refused for good: its grant stays for a retry.
func isAgentOAuthAdmissionRefusal(err error) bool {
	if isManagedStandingUnread(err) {
		return false
	}
	return errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted)
}

func (s *AgentOAuthService) invalidate(ctx context.Context, request *AgentAuthorization) error {
	if _, err := s.repo(ctx).MutateAgentAuthorization(ctx, request.ID, AgentOAuthMutation{Operation: AgentOAuthRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()}); err != nil {
		return err
	}
	s.auditRevocation(ctx, request.OwnerID, request.ID)
	return ErrAgentOAuthGrant
}

func (s *AgentOAuthService) auditRevocation(ctx context.Context, owner, id string) {
	s.auth.audit.Log(ctx, audit.EventAgentOAuthRevoked, audit.WithActor(owner), audit.WithTarget(id), audit.WithSuccess(true))
}

func (s *AgentOAuthService) issue(ctx context.Context, request *AgentAuthorization, operation, presentedHash string) (*AgentOAuthTokens, error) {
	authority, currentExpiry, err := s.admittedAuthority(ctx, request)
	if err != nil {
		return nil, err
	}
	now := s.auth.nowMs()
	expires := managedTokenCapMs(s.auth.cfg, authority.Owner, now, min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.AgentOAuthAccessSeconds)*time.Second.Milliseconds()))
	if expires/time.Second.Milliseconds() <= now/time.Second.Milliseconds() {
		return nil, ErrAgentOAuthGrant
	}
	sid := request.SessionID
	if operation == AgentOAuthRedeem {
		sid = rand.Text()
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	claims := jwtpkg.DelegatedAccessClaims{Sub: request.AgentID, Kind: UserKindAgent, Actor: jwtpkg.DelegatedActor{Sub: request.OwnerID}, Issuer: s.auth.cfg.JWTIssuer, Project: s.auth.projectID(ctx), Audience: []string{request.Resource}, ClientID: request.ClientID, Scope: strings.Join(request.Scopes, " "), GrantID: request.ID, SID: sid, IssuedAt: now / time.Second.Milliseconds(), ExpiresAt: expires / time.Second.Milliseconds(), JWTID: rand.Text(), IsMinor: owner.IsMinor}
	token, err := s.signer.SignDelegatedAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	m := AgentOAuthMutation{Operation: operation, AtMs: now, AuthorityFingerprint: authority.Fingerprint(), SessionID: sid}
	refresh := ""
	if slices.Contains(authority.Client.Registration.GrantTypes, OAuthGrantRefreshToken) {
		refresh = rand.Text()
		m.NextRefreshHash = agentOAuthHash(refresh)
		m.RefreshExpiresAtMs = min(request.GrantExpiresAtMs, currentExpiry, now+int64(s.auth.cfg.AgentOAuthRefreshIdleSeconds)*time.Second.Milliseconds())
	}
	if operation == AgentOAuthRedeem {
		m.CodeHash = presentedHash
	} else {
		m.RefreshHash = presentedHash
	}
	if _, err = s.repo(ctx).MutateAgentAuthorization(ctx, request.ID, m); err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventAgentOAuthIssued, audit.WithActor(request.OwnerID), audit.WithTarget(request.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"agent_id": request.AgentID, "client_id": request.ClientID, "operation": operation}))
	lifetime := claims.ExpiresAt - claims.IssuedAt
	if lifetime <= 0 {
		return nil, ErrAgentOAuthGrant
	}
	return &AgentOAuthTokens{AccessToken: token, RefreshToken: refresh, ExpiresIn: uint64(lifetime), Scope: claims.Scope}, nil
}

func (s *AgentOAuthService) Redeem(ctx context.Context, client, redirect, resource, code, verifier string) (*AgentOAuthTokens, error) {
	request, err := s.repo(ctx).FindAgentAuthorizationByCode(ctx, agentOAuthHash(code))
	if err != nil {
		return nil, err
	}
	if request == nil || request.CodeUsedAtMs != 0 || request.CodeExpiresAtMs <= s.auth.nowMs() || request.ClientID != client || request.RedirectURI != redirect || request.Resource != resource || !VerifyAgentPKCE(verifier, request.Challenge) {
		return nil, ErrAgentOAuthGrant
	}
	return s.issue(ctx, request, AgentOAuthRedeem, agentOAuthHash(code))
}

func (s *AgentOAuthService) Refresh(ctx context.Context, client, resource, raw, scope string) (*AgentOAuthTokens, error) {
	request, err := s.repo(ctx).FindAgentAuthorizationByRefresh(ctx, agentOAuthHash(raw))
	if err != nil {
		return nil, err
	}
	if request == nil || request.ClientID != client || request.Resource != resource || (scope != "" && scope != strings.Join(request.Scopes, " ")) {
		return nil, ErrAgentOAuthGrant
	}
	return s.issue(ctx, request, AgentOAuthRotate, agentOAuthHash(raw))
}

func (s *AgentOAuthService) Introspect(ctx context.Context, resource, raw string) (*AgentOAuthIntrospection, error) {
	inactive := &AgentOAuthIntrospection{}
	claims, valid := s.verifiedDelegatedClaims(ctx, resource, raw)
	if !valid {
		return inactive, nil
	}
	request, err := s.repo(ctx).GetAgentAuthorization(ctx, claims.GrantID)
	if err != nil {
		return nil, err
	}
	if request == nil || request.AgentID != claims.Sub || request.OwnerID != claims.Actor.Sub || request.ClientID != claims.ClientID || request.Resource != resource || request.SessionID != claims.SID || strings.Join(request.Scopes, " ") != claims.Scope || (request.MachineID == "" && request.GrantExpiresAtMs/time.Second.Milliseconds() < claims.ExpiresAt) {
		return inactive, nil
	}
	authority, _, err := s.admittedAuthority(ctx, request)
	if err != nil {
		if errors.Is(err, ErrAgentOAuthGrant) || errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrAccountNotActive) || errors.Is(err, ErrEmailVerificationRequired) || errors.Is(err, ErrIDVRequired) || errors.Is(err, ErrDOBRequired) || errors.Is(err, ErrAccessNotAllowed) || errors.Is(err, ErrProductAgeRestricted) {
			return inactive, nil
		}
		return nil, err
	}
	if _, err = s.repo(ctx).MutateAgentAuthorization(ctx, request.ID, AgentOAuthMutation{Operation: AgentOAuthValidate, AtMs: s.auth.nowMs(), AuthorityFingerprint: authority.Fingerprint()}); err != nil {
		if errors.Is(err, ErrAgentOAuthGrant) {
			return inactive, nil
		}
		return nil, err
	}
	owner := *authority.Owner
	s.auth.stampAgeBand(WithProduct(ctx, request.Product), &owner)
	actor := claims.Actor
	return &AgentOAuthIntrospection{Active: true, Subject: claims.Sub, Kind: claims.Kind, Actor: &actor, Issuer: claims.Issuer, Project: claims.Project, Audience: claims.Audience, ClientID: claims.ClientID, Scope: claims.Scope, GrantID: claims.GrantID, SID: claims.SID, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, IsMinor: owner.IsMinor}, nil
}

func (s *AgentOAuthService) List(ctx context.Context, human AgentOAuthHuman, after string, limit int) ([]*AgentAuthorization, error) {
	if _, err := s.human(ctx, human, false); err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = defaultAgentOAuthListLimit
	}
	if limit < 1 || limit > MaxAgentOAuthListLimit || (after != "" && !validOAuthClientID(after)) {
		return nil, ErrInvalidArgument
	}
	return s.repo(ctx).ListAgentAuthorizations(ctx, human.UserID, after, limit)
}

func (s *AgentOAuthService) Revoke(ctx context.Context, human AgentOAuthHuman, id string) error {
	if !validOAuthClientID(id) {
		return ErrInvalidArgument
	}
	if _, err := s.human(ctx, human, false); err != nil {
		return err
	}
	_, err := s.repo(ctx).MutateAgentAuthorization(ctx, id, AgentOAuthMutation{Operation: AgentOAuthRevoke, OwnerID: human.UserID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, human.UserID, id)
	}
	return err
}

func (s *AgentOAuthService) RevokeToken(ctx context.Context, client, raw string) error {
	request, err := s.repo(ctx).FindAgentAuthorizationByRefresh(ctx, agentOAuthHash(raw))
	if err != nil {
		return err
	}
	if request == nil {
		return nil
	}
	if request.ClientID != client {
		return nil
	}
	_, err = s.repo(ctx).MutateAgentAuthorization(ctx, request.ID, AgentOAuthMutation{Operation: AgentOAuthRevoke, OwnerID: request.OwnerID, AtMs: s.auth.nowMs()})
	if err == nil {
		s.auditRevocation(ctx, request.OwnerID, request.ID)
	}
	return err
}

func (s *AuthService) OAuthProtocolClient(ctx context.Context, id string) (*OAuthClient, error) {
	if !s.cfg.AgentOAuthEnabled {
		return nil, ErrAgentOAuthDisabled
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

func (s *AgentOAuthService) verifiedDelegatedClaims(ctx context.Context, resource, raw string) (*jwtpkg.DelegatedAccessClaims, bool) {
	claims, err := jwtpkg.VerifyDelegatedAccessToken(raw, s.auth.signer, s.auth.cfg.JWTIssuer, s.auth.projectID(ctx), resource)
	return claims, err == nil
}
