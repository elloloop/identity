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
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

const (
	maxNonHumanIdentityPublicKeyBytes = 256

	nonHumanIdentityKeyRevokedImmediately = "immediate"
	nonHumanIdentityKeyRevokedAtDeadline  = "deadline"
)

// The results RegisterNonHumanIdentityKey is counted under, and the reasons a
// refused one is audited with.
const (
	nonHumanIdentityKeyRegistrationCreated  = "created"
	nonHumanIdentityKeyRegistrationExisting = "existing"
	nonHumanIdentityKeyRegistrationDenied   = "denied"
	nonHumanIdentityKeyRegistrationError    = "error"
	nonHumanIdentityKeyRegistrationInvalid  = "invalid"
	nonHumanIdentityKeyRegistrationApproval = "approval_refused"
	nonHumanIdentityKeyRegistrationConflict = "conflict"

	nonHumanIdentityKeyRefusedInvalidRequest = "invalid_request"
	nonHumanIdentityKeyRefusedAgentNotActive = "agent_not_active"

	nonHumanIdentityKeyConflictExternalIDRevoked  = "external_id_revoked"
	nonHumanIdentityKeyConflictPublicKey          = "public_key_registered"
	nonHumanIdentityKeyConflictRegistrationDiffer = "registration_differs"

	// The steps at which a registration's approval does not qualify, beside
	// the parts NonHumanIdentityKeyApproval.Mismatch names.
	nonHumanIdentityKeyApprovalMissing     = "approval_id"
	nonHumanIdentityKeyApprovalUnknown     = "unknown"
	nonHumanIdentityKeyApprovalUsed        = "used"
	nonHumanIdentityKeyApprovalExpired     = "expired"
	nonHumanIdentityKeyApprovalNotAdmitted = "not_admitted"
)

var (
	ErrNonHumanIdentityKeysDisabled   = errors.New("non-human identity keys are disabled")
	ErrNonHumanIdentityKeyConflict    = errors.New("non-human identity key conflicts with an existing registration")
	errNonHumanIdentityKeyProvisioner = fmt.Errorf("%w: invalid non-human identity key provisioner credential", ErrPermissionDenied)
	errNonHumanIdentityKeyApproval    = fmt.Errorf("%w: the approval is missing, expired or used, approves another agent, external id, set of labels or public key, or stands on a person the project no longer admits", ErrPermissionDenied)
	errNonHumanIdentityKeyUnknown     = fmt.Errorf("%w: the agent has no such key", ErrNotFound)
)

// The operations a person makes on an agent's keys, authorized and audited
// as every operation on an agent is (authorizeAgentAction).
var (
	nonHumanIdentityKeyOpListKeys = agentOperation{audit.EventNonHumanIdentityKeysListed}
	nonHumanIdentityKeyOpStopKey  = agentOperation{audit.EventNonHumanIdentityKeyRevoked}
)

// NonHumanIdentityKeyRegistration is one RegisterNonHumanIdentityKey request.
// Algorithm is NonHumanIdentityKeyECDSAP256 and PublicKey a DER
// SubjectPublicKeyInfo of a P-256 key; ApprovalID is an approval of exactly
// this registration.
type NonHumanIdentityKeyRegistration struct {
	ExternalID  string
	AgentUserID string
	Labels      map[string]string
	PublicKey   []byte
	Algorithm   string
	ApprovalID  string
}

// NonHumanIdentityKeyService lets a signed-in person approve a non-human
// identity key for an agent, a provisioning service (a service holding a
// non_human_identity_key_provisioner credential) register the key with that
// approval and revoke it, the key's holder exchange an assertion signed with
// it for an access token for the agent, and the agent's owner or a project
// admin see its keys and stop them. What the token says of the key always
// comes from the stored key, and its act.sub from the approval.
//
// The rules it shares with every other way an agent gets a token are
// AuthService's, never its own: who may act on an agent
// (authorizeAgentAction), who may grant authority that outlasts a session
// (delegatingPerson) and whether a person is admitted to stand behind an
// agent's token (admitAgentOwner). When an approval or a key has ended is
// the store's to say, by its own clock.
type NonHumanIdentityKeyService struct {
	auth        *AuthService
	credentials DirectoryCredentialStore
	base        Repository
	signer      jwtpkg.NonHumanIdentitySigner
	metrics     nonHumanIdentityKeyMetrics
}

type nonHumanIdentityKeyMetrics struct {
	registered *prometheus.CounterVec
	revoked    *prometheus.CounterVec
}

func newNonHumanIdentityKeyMetrics(reg prometheus.Registerer) (nonHumanIdentityKeyMetrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	metrics := nonHumanIdentityKeyMetrics{
		registered: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "identity_non_human_identity_keys_registered_total",
			Help: "RegisterNonHumanIdentityKey calls, labelled by result.",
		}, []string{"result"}),
		revoked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "identity_non_human_identity_keys_revoked_total",
			Help: "RevokeNonHumanIdentityKey and StopNonHumanIdentityKey calls that set or brought forward when a key stops working, labelled by schedule: immediate, or a later deadline.",
		}, []string{"schedule"}),
	}
	for _, c := range []prometheus.Collector{metrics.registered, metrics.revoked} {
		if err := reg.Register(c); err != nil {
			return nonHumanIdentityKeyMetrics{}, fmt.Errorf("non-human identity key metrics: %w", err)
		}
	}
	return metrics, nil
}

// NewNonHumanIdentityKeyService builds the service on auth, whose
// configuration, signer and audit log it uses. base is the account and key
// store, read with no session cache in front of it; any driver serves.
// credentials is where a provisioning service's credential is looked up,
// which only a control plane holds.
func NewNonHumanIdentityKeyService(auth *AuthService, credentials DirectoryCredentialStore, base Repository, reg prometheus.Registerer) (*NonHumanIdentityKeyService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.NonHumanIdentityKeysEnabled {
		return nil, ErrNonHumanIdentityKeysDisabled
	}
	if err := auth.cfg.ValidateNonHumanIdentityKeys(); err != nil {
		return nil, err
	}
	if credentials == nil {
		return nil, errors.New("non-human identity keys require a control plane, which holds the non_human_identity_key_provisioner credentials that register them")
	}
	if _, ok := base.WithProject(auth.cfg.DefaultProjectID).(NonHumanIdentityKeyRepository); !ok {
		return nil, errors.New("non-human identity keys require a repository that stores them")
	}
	signer, ok := auth.signer.(jwtpkg.NonHumanIdentitySigner)
	if !ok {
		return nil, errors.New("non-human identity keys require a signer with the non-human identity token profile")
	}
	metrics, err := newNonHumanIdentityKeyMetrics(reg)
	if err != nil {
		return nil, err
	}
	return &NonHumanIdentityKeyService{auth: auth, credentials: credentials, base: base, signer: signer, metrics: metrics}, nil
}

// accounts is the account and session store of the request's project.
func (s *NonHumanIdentityKeyService) accounts(ctx context.Context) Repository {
	return s.base.WithProject(s.auth.projectID(ctx))
}

func (s *NonHumanIdentityKeyService) repo(ctx context.Context) NonHumanIdentityKeyRepository {
	return s.accounts(ctx).(NonHumanIdentityKeyRepository)
}

// provisioner authenticates presentedKey as a
// non_human_identity_key_provisioner credential and returns it with ctx
// scoped to its project.
func (s *NonHumanIdentityKeyService) provisioner(ctx context.Context, presentedKey string) (context.Context, *AdminProjectCredential, error) {
	publicID, secret, ok := strings.Cut(presentedKey, rawKeySeparator)
	if !ok || publicID == "" || secret == "" {
		return ctx, nil, errNonHumanIdentityKeyProvisioner
	}
	cred, reason, err := checkProjectCredential(ctx, s.credentials, CredentialKindNonHumanIdentityKeyProvisioner, publicID, secret)
	if err != nil {
		return ctx, nil, err
	}
	if cred == nil {
		return ctx, nil, errNonHumanIdentityKeyProvisioner
	}
	ctx = WithProjectScope(ctx, &ProjectScope{ProjectID: cred.ProjectID})
	if reason != "" {
		s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyProvisionerRefused, audit.WithActor(credentialActor(cred)), audit.WithSuccess(false), audit.WithDetails(map[string]any{"reason": reason}))
		return ctx, nil, errNonHumanIdentityKeyProvisioner
	}
	return ctx, cred, nil
}

// RegisterNonHumanIdentityKey stores the key under its external id, or
// returns the key that external id already has when the registration is the
// same.
func (s *NonHumanIdentityKeyService) RegisterNonHumanIdentityKey(ctx context.Context, presentedKey string, input NonHumanIdentityKeyRegistration) (*NonHumanIdentityKey, error) {
	key, result, err := s.register(ctx, presentedKey, input)
	s.metrics.registered.WithLabelValues(result).Inc()
	return key, err
}

// nonHumanIdentityKeyRefusal is one refused registration: the result it is
// counted under, what the audit log says of it, and the error the caller
// gets.
type nonHumanIdentityKeyRefusal struct {
	result  string
	details map[string]any
	err     error
}

func invalidNonHumanIdentityKeyRegistration(field string) nonHumanIdentityKeyRefusal {
	return nonHumanIdentityKeyRefusal{nonHumanIdentityKeyRegistrationInvalid, map[string]any{"reason": nonHumanIdentityKeyRefusedInvalidRequest, "field": field}, ErrInvalidArgument}
}

func refusedNonHumanIdentityKeyApproval(step string) nonHumanIdentityKeyRefusal {
	return nonHumanIdentityKeyRefusal{nonHumanIdentityKeyRegistrationApproval, map[string]any{"reason": nonHumanIdentityKeyRegistrationApproval, "step": step}, errNonHumanIdentityKeyApproval}
}

func conflictingNonHumanIdentityKeyRegistration(conflict string) nonHumanIdentityKeyRefusal {
	return nonHumanIdentityKeyRefusal{nonHumanIdentityKeyRegistrationConflict, map[string]any{"reason": nonHumanIdentityKeyRegistrationConflict, "conflict": conflict}, ErrNonHumanIdentityKeyConflict}
}

// invalidNonHumanIdentityKeyRegistrationField names the first field of input
// that is not well formed, and is empty when all are.
func invalidNonHumanIdentityKeyRegistrationField(input NonHumanIdentityKeyRegistration) string {
	switch {
	case !validOAuthClientID(input.ExternalID):
		return "external_id"
	case !validOAuthClientID(input.AgentUserID):
		return "agent_user_id"
	case !validNonHumanIdentityKeyLabels(input.Labels):
		return "labels"
	case !validNonHumanIdentityPublicKey(input.Algorithm, input.PublicKey):
		return "public_key"
	}
	return ""
}

func (s *NonHumanIdentityKeyService) register(ctx context.Context, presentedKey string, input NonHumanIdentityKeyRegistration) (*NonHumanIdentityKey, string, error) {
	ctx, cred, err := s.provisioner(ctx, presentedKey)
	if err != nil {
		return nil, registrationResult(err), err
	}
	key, result, refusal, err := s.registerFor(ctx, cred, input)
	if refusal != nil {
		s.auditRefusedRegistration(ctx, cred, input, *refusal)
		return nil, refusal.result, refusal.err
	}
	return key, result, err
}

// registerFor registers input for an accepted credential. It returns the key
// and how the registration is counted, or the refusal, or the error of a
// registration that could not be judged and may be tried again.
func (s *NonHumanIdentityKeyService) registerFor(ctx context.Context, cred *AdminProjectCredential, input NonHumanIdentityKeyRegistration) (*NonHumanIdentityKey, string, *nonHumanIdentityKeyRefusal, error) {
	refuse := func(refusal nonHumanIdentityKeyRefusal) (*NonHumanIdentityKey, string, *nonHumanIdentityKeyRefusal, error) {
		return nil, "", &refusal, nil
	}
	fail := func(err error) (*NonHumanIdentityKey, string, *nonHumanIdentityKeyRefusal, error) {
		return nil, registrationResult(err), nil, err
	}
	if field := invalidNonHumanIdentityKeyRegistrationField(input); field != "" {
		return refuse(invalidNonHumanIdentityKeyRegistration(field))
	}
	input.Labels = keptLabels(input.Labels)
	if !validOAuthClientID(input.ApprovalID) {
		return refuse(refusedNonHumanIdentityKeyApproval(nonHumanIdentityKeyApprovalMissing))
	}
	ctx, err := s.auth.activeProjectPolicyContext(ctx)
	if err != nil {
		return fail(err)
	}
	agent, err := s.activeAgent(ctx, input.AgentUserID)
	if err != nil {
		return fail(err)
	}
	if agent == nil {
		return refuse(nonHumanIdentityKeyRefusal{nonHumanIdentityKeyRegistrationInvalid, map[string]any{"reason": nonHumanIdentityKeyRefusedAgentNotActive}, ErrInvalidArgument})
	}
	repo := s.repo(ctx)
	approval, err := repo.GetNonHumanIdentityKeyApproval(ctx, input.ApprovalID)
	if err != nil {
		return fail(err)
	}
	proposal := &NonHumanIdentityKey{ID: rand.Text(), ExternalID: input.ExternalID, AgentUserID: input.AgentUserID, Labels: input.Labels, PublicKey: input.PublicKey, Algorithm: input.Algorithm, ApprovalID: input.ApprovalID, AgentOwnerUserID: agent.OwnerUserID, ProvisionerCredentialID: cred.ID}
	// The store consumes only the approval read here, by the person named
	// here, and that person is named only once they and the agent's owner
	// have been admitted again: an approval this did not see consumes
	// nothing.
	if approval != nil && approval.UsedExternalID == "" {
		proposal.ApprovedByUserID = approval.ApprovedByUserID
		if approval.Mismatch(proposal) == "" {
			_, admitted, err := s.standing(ctx, agent, approval.AgentOwnerUserID, approval.ApprovedByUserID)
			if err != nil {
				return fail(err)
			}
			if !admitted {
				return refuse(refusedNonHumanIdentityKeyApproval(nonHumanIdentityKeyApprovalNotAdmitted))
			}
		}
	}
	stored, err := repo.RegisterNonHumanIdentityKey(ctx, proposal, nonHumanIdentityKeysConfig(ProjectScopeFromContext(ctx)).maxLifetime())
	switch {
	case errors.Is(err, ErrAlreadyExists):
		return refuse(conflictingNonHumanIdentityKeyRegistration(nonHumanIdentityKeyConflictPublicKey))
	case errors.Is(err, ErrNonHumanIdentityKeyExternalIDRevoked):
		return refuse(conflictingNonHumanIdentityKeyRegistration(nonHumanIdentityKeyConflictExternalIDRevoked))
	case errors.Is(err, ErrNonHumanIdentityKeyApprovalRefused):
		return refuse(refusedNonHumanIdentityKeyApproval(unqualifiedNonHumanIdentityKeyApproval(approval, proposal)))
	case err != nil:
		return fail(err)
	}
	if stored.ID != proposal.ID {
		if stored.RevokedAtMs != 0 || stored.AgentUserID != input.AgentUserID || !maps.Equal(stored.Labels, input.Labels) || stored.Algorithm != input.Algorithm || stored.ApprovalID != input.ApprovalID || !bytes.Equal(stored.PublicKey, input.PublicKey) {
			return refuse(conflictingNonHumanIdentityKeyRegistration(nonHumanIdentityKeyConflictRegistrationDiffer))
		}
		return stored, nonHumanIdentityKeyRegistrationExisting, nil, nil
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyRegistered, audit.WithActor(credentialActor(cred)), audit.WithTarget(stored.AgentUserID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"key_id": stored.ID, "external_id": stored.ExternalID, "labels": stored.Labels, "algorithm": stored.Algorithm, "key_fingerprint": hex.EncodeToString(NonHumanIdentityPublicKeySHA256(stored.PublicKey)), "approval_id": stored.ApprovalID, "approved_by_user_id": stored.ApprovedByUserID, "agent_owner_user_id": stored.AgentOwnerUserID, "expires_at_ms": stored.ExpiresAtMs}))
	return stored, nonHumanIdentityKeyRegistrationCreated, nil, nil
}

// unqualifiedNonHumanIdentityKeyApproval names why the store did not consume
// approval for proposal, from the approval as it was read before: it is what
// the audit log says, not what decided.
func unqualifiedNonHumanIdentityKeyApproval(approval *NonHumanIdentityKeyApproval, proposal *NonHumanIdentityKey) string {
	switch {
	case approval == nil:
		return nonHumanIdentityKeyApprovalUnknown
	case approval.UsedExternalID != "":
		return nonHumanIdentityKeyApprovalUsed
	}
	if part := approval.Mismatch(proposal); part != "" {
		return part
	}
	return nonHumanIdentityKeyApprovalExpired
}

// auditRefusedRegistration records a registration an accepted credential was
// refused. It repeats the request's own values only once they are known to
// be well formed, so a malformed one adds nothing unbounded to the log.
func (s *NonHumanIdentityKeyService) auditRefusedRegistration(ctx context.Context, cred *AdminProjectCredential, input NonHumanIdentityKeyRegistration, refusal nonHumanIdentityKeyRefusal) {
	details := maps.Clone(refusal.details)
	details["has_approval_id"] = input.ApprovalID != ""
	options := []audit.Option{audit.WithActor(credentialActor(cred)), audit.WithSuccess(false), audit.WithDetails(details)}
	if invalidNonHumanIdentityKeyRegistrationField(input) == "" {
		details["external_id"], details["labels"] = input.ExternalID, keptLabels(input.Labels)
		details["key_fingerprint"] = hex.EncodeToString(NonHumanIdentityPublicKeySHA256(input.PublicKey))
		options = append(options, audit.WithTarget(input.AgentUserID))
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyRegistrationRefused, options...)
}

func registrationResult(err error) string {
	switch {
	case errors.Is(err, ErrPermissionDenied):
		return nonHumanIdentityKeyRegistrationDenied
	case errors.Is(err, ErrInvalidArgument):
		return nonHumanIdentityKeyRegistrationInvalid
	default:
		return nonHumanIdentityKeyRegistrationError
	}
}

// RevokeNonHumanIdentityKey makes the key registered under externalID stop
// working at deadline, or now when deadline is zero or past, and returns when
// it stops working. A key that already stops sooner keeps its time. An
// external id with no key is ended at once, so that no key can be registered
// under it afterwards, and the time returned is zero. Now is the store's.
func (s *NonHumanIdentityKeyService) RevokeNonHumanIdentityKey(ctx context.Context, presentedKey, externalID, reason string, deadline time.Time) (time.Time, error) {
	ctx, cred, err := s.provisioner(ctx, presentedKey)
	if err != nil {
		return time.Time{}, err
	}
	if !validOAuthClientID(externalID) || !validNonHumanIdentityKeyRevocationReason(reason) {
		return time.Time{}, ErrInvalidArgument
	}
	var deadlineMs int64
	if !deadline.IsZero() {
		deadlineMs = deadline.UnixMilli()
	}
	revocation, err := s.repo(ctx).RevokeNonHumanIdentityKey(ctx, externalID, reason, deadlineMs)
	if err != nil {
		return time.Time{}, err
	}
	s.recordRevocation(ctx, revocation, externalID, reason, audit.WithActor(credentialActor(cred)))
	if revocation.KeyID == "" {
		return time.Time{}, nil
	}
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// recordRevocation counts and audits a revocation that recorded something
// new; by names who made it. The event's target is the key. An external id
// ended before it had a key names none, says so in key_registered, and is
// not counted: no key stopped.
func (s *NonHumanIdentityKeyService) recordRevocation(ctx context.Context, revocation NonHumanIdentityKeyRevocation, externalID, reason string, by ...audit.Option) {
	if !revocation.Changed {
		return
	}
	details := map[string]any{"external_id": externalID, "reason": reason, "key_registered": revocation.KeyID != ""}
	options := []audit.Option{audit.WithSuccess(true), audit.WithDetails(details)}
	if revocation.KeyID != "" {
		details["revoked_at_ms"] = revocation.StopsAtMs
		options = append(options, audit.WithTarget(revocation.KeyID))
		schedule := nonHumanIdentityKeyRevokedImmediately
		if revocation.Scheduled {
			schedule = nonHumanIdentityKeyRevokedAtDeadline
		}
		s.metrics.revoked.WithLabelValues(schedule).Inc()
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyRevoked, append(options, by...)...)
}

// ListNonHumanIdentityKeys returns a page of agentUserID's keys, stopped ones
// included, to its owner or a project admin. A project admin's look at
// someone else's agent is recorded; an owner's at their own is not, as with
// their agents.
func (s *NonHumanIdentityKeyService) ListNonHumanIdentityKeys(ctx context.Context, callerID, agentUserID, after string, limit int, ip, userAgent string) ([]*NonHumanIdentityKey, error) {
	if limit == 0 {
		limit = defaultNonHumanIdentityKeyListLimit
	}
	if !validOAuthClientID(agentUserID) || limit < 1 || limit > MaxNonHumanIdentityKeyListLimit || after != "" && !validOAuthClientID(after) {
		return nil, ErrInvalidArgument
	}
	agent, err := s.auth.authorizeAgentAction(ctx, nonHumanIdentityKeyOpListKeys, callerID, agentUserID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	keys, err := s.repo(ctx).ListNonHumanIdentityKeys(ctx, agent.ID, after, limit)
	if err != nil {
		return nil, err
	}
	if agent.OwnerUserID != callerID {
		s.auth.auditAgentAction(ctx, nonHumanIdentityKeyOpListKeys, callerID, agent.ID, true, ip, userAgent, nil)
	}
	return keys, nil
}

// StopNonHumanIdentityKey makes keyID, one of agentUserID's keys, stop working
// now, for the agent's owner or a project admin, and returns when it
// stopped: now, or the earlier time something else stopped it.
func (s *NonHumanIdentityKeyService) StopNonHumanIdentityKey(ctx context.Context, callerID, agentUserID, keyID, ip, userAgent string) (time.Time, error) {
	if !validOAuthClientID(agentUserID) || !validOAuthClientID(keyID) {
		return time.Time{}, ErrInvalidArgument
	}
	agent, err := s.auth.authorizeAgentAction(ctx, nonHumanIdentityKeyOpStopKey, callerID, agentUserID, ip, userAgent)
	if err != nil {
		return time.Time{}, err
	}
	repo := s.repo(ctx)
	key, err := repo.GetNonHumanIdentityKey(ctx, keyID)
	if err != nil {
		return time.Time{}, err
	}
	if key == nil || key.AgentUserID != agent.ID {
		return time.Time{}, errNonHumanIdentityKeyUnknown
	}
	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, key.ExternalID, NonHumanIdentityKeyStopped, 0)
	if err != nil {
		return time.Time{}, err
	}
	if revocation.KeyID != key.ID {
		return time.Time{}, errNonHumanIdentityKeyUnknown
	}
	s.recordRevocation(ctx, revocation, key.ExternalID, NonHumanIdentityKeyStopped, audit.WithActor(callerID), audit.WithIP(ip), audit.WithUserAgent(userAgent))
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// Exchange issues an access token naming the key's agent, external id and
// labels for an assertion the key signed. The assertion must be from the key
// (verified with the registered public key), for this issuer and the
// request's project, and no longer than a minute; the store then accepts it
// once, while the key works and within its window, by the store's clock.
// Every refusal is ErrUnauthenticated, whatever refused.
func (s *NonHumanIdentityKeyService) Exchange(ctx context.Context, assertion string) (*AgentOAuthTokens, error) {
	keyID, err := jwtpkg.NonHumanIdentityKeyAssertionKeyID(assertion)
	if err != nil || !validOAuthClientID(keyID) {
		return nil, ErrUnauthenticated
	}
	repo := s.repo(ctx)
	key, err := repo.GetNonHumanIdentityKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrUnauthenticated
	}
	project := s.auth.projectID(ctx)
	claims, err := jwtpkg.VerifyNonHumanIdentityKeyAssertion(assertion, nonHumanIdentityPublicKey(key))
	if err != nil || claims.KeyID != key.ID || claims.Issuer != s.auth.cfg.JWTIssuer || claims.Project != project || !validOAuthClientID(claims.JWTID) {
		return nil, ErrUnauthenticated
	}
	behind, err := s.standingBehind(ctx, key)
	if err != nil {
		return nil, err
	}
	second := time.Second.Milliseconds()
	stopsAtMs, accepted, err := repo.UseNonHumanIdentityKeyAssertion(ctx, NonHumanIdentityKeyAssertionUse{KeyID: key.ID, JWTID: claims.JWTID, NotBeforeMs: max(claims.IssuedAt, claims.NotBefore) * second, ExpiresAtMs: claims.ExpiresAt * second})
	if err != nil {
		return nil, err
	}
	if !accepted {
		return nil, ErrUnauthenticated
	}
	nowMs := s.auth.nowMs()
	expiresAtMs := min(nowMs+config.NonHumanIdentityAccessSeconds*second, stopsAtMs)
	for _, person := range behind {
		expiresAtMs = managedTokenCapMs(s.auth.cfg, person, nowMs, expiresAtMs)
	}
	issuedAt, expiresAt := nowMs/second, expiresAtMs/second
	lifetime := expiresAt - issuedAt
	if lifetime <= 0 {
		return nil, ErrUnauthenticated
	}
	token, err := s.signer.SignNonHumanIdentityAccessToken(ctx, jwtpkg.NonHumanIdentityAccessClaims{Sub: key.AgentUserID, Kind: UserKindAgent, Actor: jwtpkg.DelegatedActor{Sub: key.ApprovedByUserID}, Issuer: s.auth.cfg.JWTIssuer, Project: project, Audience: []string{s.auth.cfg.JWTAudience}, Key: jwtpkg.NonHumanIdentityKeyClaim{ExternalID: key.ExternalID, Labels: key.Labels}, IssuedAt: issuedAt, ExpiresAt: expiresAt, JWTID: rand.Text()})
	if err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyTokenIssued, audit.WithActor(key.AgentUserID), audit.WithTarget(key.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"external_id": key.ExternalID, "labels": key.Labels, "approved_by_user_id": key.ApprovedByUserID, "agent_owner_user_id": key.AgentOwnerUserID}))
	return &AgentOAuthTokens{AccessToken: token, ExpiresIn: uint64(lifetime)}, nil
}

// standingBehind refuses a token unless the people key's tokens stand on
// still stand behind them, and returns those people: the agent's owner, and
// the person who approved the key when that is someone else.
//
// A refusal is ErrUnauthenticated, whatever refused. An admission that could
// not be judged (a managed standing or a project policy that could not be
// read) mints nothing and is returned as it is, to be retried.
func (s *NonHumanIdentityKeyService) standingBehind(ctx context.Context, key *NonHumanIdentityKey) ([]*User, error) {
	ctx, err := s.auth.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, refusedExchange(err)
	}
	agent, err := s.activeAgent(ctx, key.AgentUserID)
	if err != nil {
		return nil, err
	}
	if agent == nil {
		return nil, ErrUnauthenticated
	}
	behind, admitted, err := s.standing(ctx, agent, key.AgentOwnerUserID, key.ApprovedByUserID)
	if err != nil {
		return nil, err
	}
	if !admitted {
		return nil, ErrUnauthenticated
	}
	return behind, nil
}

// standing reports whether the people a key for agent stands on stand behind
// it now, and returns them: ownerID, who owned the agent when the key was
// approved, and approverID when that is someone else. It is asked when a key
// is registered and again for every token.
//
// The agent must still have that owner: a transfer ends the key, whoever
// approved it, since nothing approved for a previous owner carries over.
// That owner must be admitted as an agent's owner is on every other token an
// agent gets (admitAgentOwner). The approver, named as the token's act.sub,
// must still be able to approve (mayApproveNonHumanIdentityKey), so a project
// admin's approval ends when they lose the role, and must be admitted too.
//
// ctx carries the project's policy (activeProjectPolicyContext). An admission
// that could not be judged is the error; a refusal is false.
func (s *NonHumanIdentityKeyService) standing(ctx context.Context, agent *User, ownerID, approverID string) ([]*User, bool, error) {
	if ownerID == "" || agent.OwnerUserID != ownerID {
		return nil, false, nil
	}
	ids := []string{ownerID}
	if approverID != ownerID {
		ids = append(ids, approverID)
	}
	behind := make([]*User, 0, len(ids))
	for _, id := range ids {
		person, err := s.accounts(ctx).GetUser(ctx, id)
		if err != nil {
			return nil, false, err
		}
		if !mayApproveNonHumanIdentityKey(person, agent) {
			return nil, false, nil
		}
		if err := s.auth.admitAgentOwner(ctx, person, ""); err != nil {
			if isAgentOAuthAdmissionRefusal(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		behind = append(behind, person)
	}
	return behind, true, nil
}

// refusedExchange is an admission error as a non-human identity key exchange
// answers it: a refusal of the person is ErrUnauthenticated, as every
// refusal of the exchange is, and anything else (an admission that could not
// be judged) stays what it was.
func refusedExchange(err error) error {
	if isAgentOAuthAdmissionRefusal(err) {
		return ErrUnauthenticated
	}
	return err
}

// mayApproveNonHumanIdentityKey is the rule every action on an agent follows
// (mayActOnAgent), for approving a non-human identity key: an active person
// who owns the active agent, or a project admin.
func mayApproveNonHumanIdentityKey(person, agent *User) bool {
	return isActivePerson(person) && mayActOnAgent(person, agent) && isActiveStatus(agent.Status)
}

// activeAgent returns agentUserID's account when it is an active agent of
// the request's project, and nil when it is anything else.
func (s *NonHumanIdentityKeyService) activeAgent(ctx context.Context, agentUserID string) (*User, error) {
	user, err := s.accounts(ctx).GetUser(ctx, agentUserID)
	if err != nil || !user.IsAgent() || !isActiveStatus(user.Status) {
		return nil, err
	}
	return user, nil
}

// validNonHumanIdentityKeyRevocationReason reports whether a provisioning
// service may give reason: the others are a person's or the store's own.
func validNonHumanIdentityKeyRevocationReason(reason string) bool {
	switch reason {
	case NonHumanIdentityKeyDeprovisioned, NonHumanIdentityKeyRetired, NonHumanIdentityKeyRemoved, NonHumanIdentityKeyCompromised:
		return true
	}
	return false
}

// validNonHumanIdentityKeyLabels reports whether labels are within the limits
// a key's and an approval's labels share. No labels at all are within them.
func validNonHumanIdentityKeyLabels(labels map[string]string) bool {
	if len(labels) > MaxNonHumanIdentityKeyLabels {
		return false
	}
	for name, value := range labels {
		if !validNonHumanIdentityKeyLabelName(name) || len(value) > MaxNonHumanIdentityKeyLabelValueBytes || !validOAuthClientID(value) {
			return false
		}
	}
	return true
}

// keptLabels is labels as a key or an approval keeps them: never nil, so
// that a key with none stores, shows and carries an empty set.
func keptLabels(labels map[string]string) map[string]string {
	if labels == nil {
		return map[string]string{}
	}
	return labels
}

// validNonHumanIdentityKeyLabelName accepts lower-case letters, digits and
// "_", starting with a letter, up to the limit on a name.
func validNonHumanIdentityKeyLabelName(name string) bool {
	if name == "" || len(name) > MaxNonHumanIdentityKeyLabelNameBytes || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
	})
}

// validNonHumanIdentityPublicKey accepts only the canonical DER
// SubjectPublicKeyInfo of an ECDSA P-256 key, so one key has one stored form
// and one SHA-256.
func validNonHumanIdentityPublicKey(algorithm string, der []byte) bool {
	if algorithm != NonHumanIdentityKeyECDSAP256 || len(der) == 0 || len(der) > maxNonHumanIdentityPublicKeyBytes {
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

// NonHumanIdentityPublicKeySHA256 is the SHA-256 of a key's DER
// SubjectPublicKeyInfo: what an approval names the key by, and the
// fingerprint the audit log records.
func NonHumanIdentityPublicKeySHA256(der []byte) []byte {
	sum := sha256.Sum256(der)
	return sum[:]
}

// nonHumanIdentityPublicKey is the stored key as the P-256 public key an
// assertion is verified with, or nil for a key stored as anything else, which
// verifies nothing.
func nonHumanIdentityPublicKey(key *NonHumanIdentityKey) *ecdsa.PublicKey {
	if key.Algorithm != NonHumanIdentityKeyECDSAP256 {
		return nil
	}
	parsed, err := x509.ParsePKIXPublicKey(key.PublicKey)
	if err != nil {
		return nil
	}
	public, _ := parsed.(*ecdsa.PublicKey)
	return public
}
