package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

const (
	teammateKeyChallengeDomain   = "identity.agent-machine.v1"
	teammateKeyExchangeOperation = "exchange_teammate"
	maxTeammatePublicKeyBytes    = 256

	teammateRevokedImmediately = "immediate"
	teammateRevokedAtDeadline  = "deadline"
)

var (
	ErrTeammateKeysDisabled = errors.New("teammate keys are disabled")
	ErrTeammateKeyConflict  = errors.New("teammate key conflicts with an existing registration")
	errTeammateKeyManager   = fmt.Errorf("%w: invalid teammate key manager credential", ErrPermissionDenied)
	errHireGrant            = fmt.Errorf("%w: the hire grant is missing, expired, used by another claim or for another hire", ErrPermissionDenied)
	errTeammateKeyUnknown   = fmt.Errorf("%w: the teammate has no such key", ErrNotFound)
)

// The operations a person makes on a teammate's keys, authorized and audited
// as every operation on an agent is (authorizeAgentAction).
var (
	teammateOpListKeys = agentOperation{audit.EventTeammateKeysListed}
	teammateOpStopKey  = agentOperation{audit.EventTeammateKeyRevoked}
)

// TeammateKeyRegistration is one RegisterTeammateKey request. Algorithm is
// TeammateKeyECDSAP256 and PublicKey a DER SubjectPublicKeyInfo of a P-256
// key; GrantID is a hire grant for TeammateID, PlacementID and CompanyID.
type TeammateKeyRegistration struct {
	ClaimID       string
	TeammateID    string
	CompanyID     string
	WorkstationID string
	PublicKey     []byte
	Algorithm     string
	GrantID       string
	PlacementID   string
}

// TeammateKeyService lets a signed-in person grant a hire, a service holding
// a teammate_key_manager credential register a teammate key with that grant
// and revoke it, a workstation exchange a challenge signed with the key for a
// teammate access token, and the teammate's owner or a project admin see its
// keys and stop them. The token's identity fields always come from the
// stored key, and its owner from the grant.
//
// The rules it shares with every other way an agent gets a token are
// AuthService's, never its own: who may act on an agent
// (authorizeAgentAction), who may grant authority that outlasts a session
// (delegatingPerson) and whether a person is admitted to stand behind an
// agent's token (admitAgentOwner).
type TeammateKeyService struct {
	auth        *AuthService
	credentials DirectoryCredentialStore
	base        Repository
	signer      jwtpkg.TeammateSigner
	metrics     teammateKeyMetrics
}

type teammateKeyMetrics struct {
	registered *prometheus.CounterVec
	revoked    *prometheus.CounterVec
}

func newTeammateKeyMetrics(reg prometheus.Registerer) (teammateKeyMetrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	metrics := teammateKeyMetrics{
		registered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "identity_teammate_keys_registered_total",
			Help: "RegisterTeammateKey calls, labelled by result.",
		}, []string{"result"}),
		revoked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "identity_teammate_keys_revoked_total",
			Help: "RevokeTeammateKey and StopTeammateKey calls that set or brought forward when a key stops working, labelled by schedule: immediate, or a later deadline.",
		}, []string{"schedule"}),
	}
	for _, c := range []prometheus.Collector{metrics.registered, metrics.revoked} {
		if err := reg.Register(c); err != nil {
			return teammateKeyMetrics{}, fmt.Errorf("teammate key metrics: %w", err)
		}
	}
	return metrics, nil
}

// NewTeammateKeyService builds the service on auth, whose configuration,
// signer, clock and audit log it uses. base is the account and key store,
// read with no session cache in front of it.
func NewTeammateKeyService(auth *AuthService, credentials DirectoryCredentialStore, base Repository, reg prometheus.Registerer) (*TeammateKeyService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.TeammateKeysEnabled {
		return nil, ErrTeammateKeysDisabled
	}
	if err := auth.cfg.ValidateTeammateKeys(); err != nil {
		return nil, err
	}
	if credentials == nil {
		return nil, errors.New("teammate keys require the postgres control plane for teammate_key_manager credentials")
	}
	if _, ok := base.WithProject(auth.cfg.DefaultProjectID).(TeammateKeyRepository); !ok {
		return nil, errors.New("teammate keys require the postgres repository")
	}
	signer, ok := auth.signer.(jwtpkg.TeammateSigner)
	if !ok {
		return nil, errors.New("teammate keys require a signer with the teammate at+jwt profile")
	}
	metrics, err := newTeammateKeyMetrics(reg)
	if err != nil {
		return nil, err
	}
	return &TeammateKeyService{auth: auth, credentials: credentials, base: base, signer: signer, metrics: metrics}, nil
}

// accounts is the account and session store of the request's project.
func (s *TeammateKeyService) accounts(ctx context.Context) Repository {
	return s.base.WithProject(s.auth.projectID(ctx))
}

func (s *TeammateKeyService) repo(ctx context.Context) TeammateKeyRepository {
	return s.accounts(ctx).(TeammateKeyRepository)
}

// manager authenticates presentedKey as a teammate_key_manager credential
// and returns it with ctx scoped to its project.
func (s *TeammateKeyService) manager(ctx context.Context, presentedKey string) (context.Context, *AdminProjectCredential, error) {
	publicID, secret, ok := strings.Cut(presentedKey, rawKeySeparator)
	if !ok || publicID == "" || secret == "" {
		return ctx, nil, errTeammateKeyManager
	}
	cred, reason, err := checkProjectCredential(ctx, s.credentials, CredentialKindTeammateKeyManager, publicID, secret)
	if err != nil {
		return ctx, nil, err
	}
	if cred == nil {
		return ctx, nil, errTeammateKeyManager
	}
	ctx = WithProjectScope(ctx, &ProjectScope{ProjectID: cred.ProjectID})
	if reason != "" {
		s.auth.audit.Log(ctx, audit.EventTeammateKeyManagerRefused, audit.WithActor(credentialActor(cred)), audit.WithSuccess(false), audit.WithDetails(map[string]any{"reason": reason}))
		return ctx, nil, errTeammateKeyManager
	}
	return ctx, cred, nil
}

// RegisterTeammateKey stores the claim's key, or returns the key id the claim
// already has when the registration is the same.
func (s *TeammateKeyService) RegisterTeammateKey(ctx context.Context, presentedKey string, input TeammateKeyRegistration) (string, error) {
	id, result, err := s.register(ctx, presentedKey, input)
	s.metrics.registered.WithLabelValues(result).Inc()
	return id, err
}

func (s *TeammateKeyService) register(ctx context.Context, presentedKey string, input TeammateKeyRegistration) (string, string, error) {
	ctx, cred, err := s.manager(ctx, presentedKey)
	if err != nil {
		return "", registrationResult(err), err
	}
	if !validOAuthClientID(input.ClaimID) || !validOAuthClientID(input.TeammateID) || !validOAuthClientID(input.CompanyID) || !validOAuthClientID(input.WorkstationID) || !validOAuthClientID(input.PlacementID) || !validTeammatePublicKey(input.Algorithm, input.PublicKey) {
		return "", "invalid", ErrInvalidArgument
	}
	if !validOAuthClientID(input.GrantID) {
		return "", "grant_refused", s.refuseHireGrant(ctx, cred, input)
	}
	teammate, err := s.activeTeammate(ctx, input.TeammateID)
	if err != nil {
		return "", registrationResult(err), err
	}
	if teammate == nil {
		return "", "invalid", ErrInvalidArgument
	}
	proposal := &TeammateKey{ID: rand.Text(), ClaimID: input.ClaimID, TeammateID: input.TeammateID, CompanyID: input.CompanyID, WorkstationID: input.WorkstationID, PublicKey: input.PublicKey, Algorithm: input.Algorithm, GrantID: input.GrantID, TeammateOwnerID: teammate.OwnerUserID, RegistrarCredentialID: cred.ID, CreatedAtMs: s.auth.nowMs()}
	stored, err := s.repo(ctx).RegisterTeammateKey(ctx, proposal, input.PlacementID)
	switch {
	case errors.Is(err, ErrAlreadyExists), errors.Is(err, ErrTeammateClaimRevoked):
		return "", "conflict", ErrTeammateKeyConflict
	case errors.Is(err, ErrHireGrantRefused):
		return "", "grant_refused", s.refuseHireGrant(ctx, cred, input)
	case err != nil:
		return "", "error", err
	}
	if stored.ID != proposal.ID {
		if stored.RevokedAtMs != 0 || stored.TeammateID != input.TeammateID || stored.CompanyID != input.CompanyID || stored.WorkstationID != input.WorkstationID || stored.Algorithm != input.Algorithm || stored.GrantID != input.GrantID || !bytes.Equal(stored.PublicKey, input.PublicKey) {
			return "", "conflict", ErrTeammateKeyConflict
		}
		return stored.ID, "existing", nil
	}
	fingerprint := sha256.Sum256(stored.PublicKey)
	s.auth.audit.Log(ctx, audit.EventTeammateKeyRegistered, audit.WithActor(credentialActor(cred)), audit.WithTarget(stored.TeammateID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"key_id": stored.ID, "claim_id": stored.ClaimID, "workstation_id": stored.WorkstationID, "company_id": stored.CompanyID, "placement_id": input.PlacementID, "algorithm": stored.Algorithm, "key_fingerprint": hex.EncodeToString(fingerprint[:]), "grant_id": stored.GrantID, "owner_user_id": stored.OwnerUserID, "teammate_owner_id": stored.TeammateOwnerID}))
	return stored.ID, "created", nil
}

func (s *TeammateKeyService) refuseHireGrant(ctx context.Context, cred *AdminProjectCredential, input TeammateKeyRegistration) error {
	s.auth.audit.Log(ctx, audit.EventHireGrantRefused, audit.WithActor(credentialActor(cred)), audit.WithTarget(input.TeammateID), audit.WithSuccess(false), audit.WithDetails(map[string]any{"claim_id": input.ClaimID, "placement_id": input.PlacementID, "company_id": input.CompanyID, "has_grant_id": input.GrantID != ""}))
	return errHireGrant
}

func registrationResult(err error) string {
	switch {
	case errors.Is(err, ErrPermissionDenied):
		return "denied"
	case errors.Is(err, ErrInvalidArgument):
		return "invalid"
	default:
		return "error"
	}
}

// RevokeTeammateKey makes the claim's key stop working at deadline, or now
// when deadline is zero or past, and returns when it stops working. A key
// that already stops sooner keeps its time. A claim with no key is ended at
// once, so that no key can be registered for it afterwards, and the time
// returned is zero.
func (s *TeammateKeyService) RevokeTeammateKey(ctx context.Context, presentedKey, claimID, reason string, deadline time.Time) (time.Time, error) {
	ctx, cred, err := s.manager(ctx, presentedKey)
	if err != nil {
		return time.Time{}, err
	}
	now := s.auth.nowFunc()
	if !validOAuthClientID(claimID) || !validTeammateKeyRevocationReason(reason) || deadline.After(now.Add(MaxTeammateKeyDrain)) {
		return time.Time{}, ErrInvalidArgument
	}
	at, schedule := now, teammateRevokedImmediately
	if deadline.After(now) {
		at, schedule = deadline, teammateRevokedAtDeadline
	}
	revocation, err := s.repo(ctx).RevokeTeammateKey(ctx, claimID, reason, at.UnixMilli(), now.UnixMilli())
	if err != nil {
		return time.Time{}, err
	}
	s.recordRevocation(ctx, revocation, claimID, reason, schedule, audit.WithActor(credentialActor(cred)))
	if revocation.KeyID == "" {
		return time.Time{}, nil
	}
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// recordRevocation counts and audits a revocation that recorded something
// new; by names who made it. The event's target is the key. A claim ended
// before it had a key names none, says so in key_registered, and is not
// counted: no key stopped.
func (s *TeammateKeyService) recordRevocation(ctx context.Context, revocation TeammateKeyRevocation, claimID, reason, schedule string, by ...audit.Option) {
	if !revocation.Changed {
		return
	}
	details := map[string]any{"claim_id": claimID, "reason": reason, "key_registered": revocation.KeyID != ""}
	options := []audit.Option{audit.WithSuccess(true), audit.WithDetails(details)}
	if revocation.KeyID != "" {
		details["revoked_at_ms"] = revocation.StopsAtMs
		options = append(options, audit.WithTarget(revocation.KeyID))
		s.metrics.revoked.WithLabelValues(schedule).Inc()
	}
	s.auth.audit.Log(ctx, audit.EventTeammateKeyRevoked, append(options, by...)...)
}

// ListTeammateKeys returns a page of teammateID's keys, revoked ones
// included, to its owner or a project admin. A project admin's look at
// someone else's teammate is recorded; an owner's at their own is not, as
// with their agents.
func (s *TeammateKeyService) ListTeammateKeys(ctx context.Context, callerID, teammateID, after string, limit int, ip, userAgent string) ([]*TeammateKey, error) {
	if limit == 0 {
		limit = defaultTeammateKeyListLimit
	}
	if !validOAuthClientID(teammateID) || limit < 1 || limit > MaxTeammateKeyListLimit || after != "" && !validOAuthClientID(after) {
		return nil, ErrInvalidArgument
	}
	teammate, err := s.auth.authorizeAgentAction(ctx, teammateOpListKeys, callerID, teammateID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	keys, err := s.repo(ctx).ListTeammateKeys(ctx, teammate.ID, after, limit)
	if err != nil {
		return nil, err
	}
	if teammate.OwnerUserID != callerID {
		s.auth.auditAgentAction(ctx, teammateOpListKeys, callerID, teammate.ID, true, ip, userAgent, nil)
	}
	return keys, nil
}

// StopTeammateKey makes keyID, one of teammateID's keys, stop working now,
// for the teammate's owner or a project admin, and returns when it stopped:
// now, or the earlier time something else stopped it.
func (s *TeammateKeyService) StopTeammateKey(ctx context.Context, callerID, teammateID, keyID, ip, userAgent string) (time.Time, error) {
	if !validOAuthClientID(teammateID) || !validOAuthClientID(keyID) {
		return time.Time{}, ErrInvalidArgument
	}
	teammate, err := s.auth.authorizeAgentAction(ctx, teammateOpStopKey, callerID, teammateID, ip, userAgent)
	if err != nil {
		return time.Time{}, err
	}
	repo := s.repo(ctx)
	key, err := repo.GetTeammateKey(ctx, keyID)
	if err != nil {
		return time.Time{}, err
	}
	if key == nil || key.TeammateID != teammate.ID {
		return time.Time{}, errTeammateKeyUnknown
	}
	now := s.auth.nowMs()
	revocation, err := repo.RevokeTeammateKey(ctx, key.ClaimID, TeammateKeyStopped, now, now)
	if err != nil {
		return time.Time{}, err
	}
	if revocation.KeyID != key.ID {
		return time.Time{}, errTeammateKeyUnknown
	}
	s.recordRevocation(ctx, revocation, key.ClaimID, TeammateKeyStopped, teammateRevokedImmediately, audit.WithActor(callerID), audit.WithIP(ip), audit.WithUserAgent(userAgent))
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// CreateChallenge issues a single-use challenge for an unrevoked key of the
// request's project.
func (s *TeammateKeyService) CreateChallenge(ctx context.Context, keyID string) (*TeammateKeyChallenge, error) {
	key, err := s.activeKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	project := s.auth.projectID(ctx)
	now := s.auth.nowMs()
	challenge := &TeammateKeyChallenge{ID: rand.Text(), KeyID: key.ID, CreatedAtMs: now, ExpiresAtMs: now + AgentMachineChallengeLifetimeMs}
	message, err := json.Marshal(struct {
		Domain      string `json:"domain"`
		Issuer      string `json:"issuer"`
		Project     string `json:"project"`
		TeammateKey string `json:"teammate_key"`
		Operation   string `json:"operation"`
		Nonce       string `json:"nonce"`
		ExpiresAtMs int64  `json:"expires_at_ms"`
	}{teammateKeyChallengeDomain, s.auth.cfg.JWTIssuer, project, key.ID, teammateKeyExchangeOperation, challenge.ID, challenge.ExpiresAtMs})
	if err != nil {
		return nil, err
	}
	challenge.Message = string(message)
	if err = s.repo(ctx).CreateTeammateKeyChallenge(ctx, challenge); err != nil {
		return nil, err
	}
	return challenge, nil
}

// Exchange verifies proof against the key's single-use challenge and issues a
// teammate access token naming the key's teammate, claim, workstation and
// company.
func (s *TeammateKeyService) Exchange(ctx context.Context, keyID string, proof AgentMachineProof) (*AgentOAuthTokens, error) {
	key, err := s.activeKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	repo := s.repo(ctx)
	if !validOAuthClientID(proof.ChallengeID) {
		return nil, ErrUnauthenticated
	}
	challenge, err := repo.GetTeammateKeyChallenge(ctx, proof.ChallengeID)
	if err != nil {
		return nil, err
	}
	nowMs := s.auth.nowMs()
	if challenge == nil || challenge.KeyID != key.ID || challenge.CreatedAtMs > nowMs || challenge.ExpiresAtMs <= nowMs || !verifyTeammateSignature(key, []byte(challenge.Message), proof.Signature) {
		return nil, ErrUnauthenticated
	}
	behind, err := s.standingBehind(ctx, key)
	if err != nil {
		return nil, err
	}
	consumed, stopsAtMs, err := repo.ConsumeTeammateKeyChallenge(ctx, challenge.ID, key.ID, nowMs)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrUnauthenticated
	}
	expiresAtMs := nowMs + config.TeammateAccessSeconds*time.Second.Milliseconds()
	if stopsAtMs != 0 {
		expiresAtMs = min(expiresAtMs, stopsAtMs)
	}
	for _, person := range behind {
		expiresAtMs = managedTokenCapMs(s.auth.cfg, person, nowMs, expiresAtMs)
	}
	issuedAt, expiresAt := nowMs/time.Second.Milliseconds(), expiresAtMs/time.Second.Milliseconds()
	lifetime := expiresAt - issuedAt
	if lifetime <= 0 {
		return nil, ErrUnauthenticated
	}
	project := s.auth.projectID(ctx)
	claims := jwtpkg.TeammateAccessClaims{Sub: key.TeammateID, Kind: UserKindAgent, Actor: jwtpkg.DelegatedActor{Sub: key.OwnerUserID}, Issuer: s.auth.cfg.JWTIssuer, Project: project, Audience: []string{s.auth.cfg.JWTAudience}, ClaimID: key.ClaimID, WorkstationID: key.WorkstationID, CompanyID: key.CompanyID, IssuedAt: issuedAt, ExpiresAt: expiresAt, JWTID: rand.Text()}
	token, err := s.signer.SignTeammateAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventTeammateAccessIssued, audit.WithActor(key.TeammateID), audit.WithTarget(key.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"claim_id": key.ClaimID, "workstation_id": key.WorkstationID, "company_id": key.CompanyID, "owner_user_id": key.OwnerUserID, "teammate_owner_id": key.TeammateOwnerID}))
	return &AgentOAuthTokens{AccessToken: token, ExpiresIn: uint64(lifetime)}, nil
}

func (s *TeammateKeyService) activeKey(ctx context.Context, keyID string) (*TeammateKey, error) {
	if !validOAuthClientID(keyID) {
		return nil, ErrUnauthenticated
	}
	key, err := s.repo(ctx).GetTeammateKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if key == nil || key.revokedBy(s.auth.nowMs()) {
		return nil, ErrUnauthenticated
	}
	return key, nil
}

// standingBehind refuses a token unless the people key's tokens stand on
// still stand behind them, and returns those people: the teammate's owner,
// and the person who granted the hire when that is someone else.
//
// The teammate must be an active agent that still has the owner the hire was
// granted under (key.TeammateOwnerID): a transfer ends the key, whoever
// granted it, since nothing approved for a previous owner carries over. That
// owner must be admitted as an agent's owner is on every other token an agent
// gets (admitAgentOwner). The grantor, named as the token's act.sub, must
// still be able to grant the hire (mayGrantHire), so a project admin's grant
// ends when they lose the role, and must be admitted too.
//
// A refusal is ErrUnauthenticated, whatever refused. An admission that could
// not be judged (a managed standing or a project policy that could not be
// read) mints nothing and is returned as it is, to be retried.
func (s *TeammateKeyService) standingBehind(ctx context.Context, key *TeammateKey) ([]*User, error) {
	ctx, err := s.auth.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, refusedExchange(err)
	}
	teammate, err := s.activeTeammate(ctx, key.TeammateID)
	if err != nil {
		return nil, err
	}
	if teammate == nil || key.TeammateOwnerID == "" || teammate.OwnerUserID != key.TeammateOwnerID {
		return nil, ErrUnauthenticated
	}
	ids := []string{key.TeammateOwnerID}
	if key.OwnerUserID != key.TeammateOwnerID {
		ids = append(ids, key.OwnerUserID)
	}
	behind := make([]*User, 0, len(ids))
	for _, id := range ids {
		person, err := s.accounts(ctx).GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		if !mayGrantHire(person, teammate) {
			return nil, ErrUnauthenticated
		}
		if err := s.auth.admitAgentOwner(ctx, person, ""); err != nil {
			return nil, refusedExchange(err)
		}
		behind = append(behind, person)
	}
	return behind, nil
}

// refusedExchange is an admission error as a teammate exchange answers it: a
// refusal of the person is ErrUnauthenticated, as every refusal of a
// teammate token is, and anything else (an admission that could not be
// judged) stays what it was.
func refusedExchange(err error) error {
	if isAgentOAuthAdmissionRefusal(err) {
		return ErrUnauthenticated
	}
	return err
}

// mayGrantHire is the rule every action on an agent follows (mayActOnAgent),
// for a hire: an active person who owns the active agent, or a project admin.
func mayGrantHire(person, teammate *User) bool {
	return isActivePerson(person) && mayActOnAgent(person, teammate) && isActiveStatus(teammate.Status)
}

// activeTeammate returns teammateID's account when it is an active agent of
// the request's project, and nil when it is anything else.
func (s *TeammateKeyService) activeTeammate(ctx context.Context, teammateID string) (*User, error) {
	user, err := s.accounts(ctx).GetUser(ctx, teammateID)
	if err != nil || !user.IsAgent() || !isActiveStatus(user.Status) {
		return nil, err
	}
	return user, nil
}

// validTeammateKeyRevocationReason reports whether a managing service may
// give reason; TeammateKeyStopped is a person's alone.
func validTeammateKeyRevocationReason(reason string) bool {
	switch reason {
	case TeammateKeyReleased, TeammateKeyReclaimed, TeammateKeyRemoved, TeammateKeyDrifted:
		return true
	}
	return false
}

// validTeammatePublicKey accepts only the canonical DER SubjectPublicKeyInfo
// of an ECDSA P-256 key, so one key has one stored form.
func validTeammatePublicKey(algorithm string, der []byte) bool {
	if algorithm != TeammateKeyECDSAP256 || len(der) == 0 || len(der) > maxTeammatePublicKeyBytes {
		return false
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	if key, ok := parsed.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P256() {
		return false
	}
	canonical, err := x509.MarshalPKIXPublicKey(parsed)
	return err == nil && bytes.Equal(canonical, der)
}

// verifyTeammateSignature accepts an ASN.1 DER ECDSA signature over the
// message's SHA-256 digest, by a key stored as ECDSA P-256.
func verifyTeammateSignature(key *TeammateKey, message, signature []byte) bool {
	if key.Algorithm != TeammateKeyECDSAP256 {
		return false
	}
	parsed, err := x509.ParsePKIXPublicKey(key.PublicKey)
	if err != nil {
		return false
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return false
	}
	digest := sha256.Sum256(message)
	return ecdsa.VerifyASN1(public, digest[:], signature)
}
