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
	"maps"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/pkg/audit"
	jwtpkg "github.com/elloloop/identity/pkg/jwt"
)

const (
	nonHumanIdentityKeyChallengeDomain   = "identity.non-human-identity-machine.v1"
	nonHumanIdentityKeyExchangeOperation = "exchange_non_human_identity_key"
	maxNonHumanIdentityPublicKeyBytes    = 256

	nonHumanIdentityKeyRevokedImmediately = "immediate"
	nonHumanIdentityKeyRevokedAtDeadline  = "deadline"
)

var (
	ErrNonHumanIdentityKeysDisabled   = errors.New("non-human identity keys are disabled")
	ErrNonHumanIdentityKeyConflict    = errors.New("non-human identity key conflicts with an existing registration")
	errNonHumanIdentityKeyProvisioner = fmt.Errorf("%w: invalid non-human identity key provisioner credential", ErrPermissionDenied)
	errNonHumanIdentityKeyApproval    = fmt.Errorf("%w: the approval is missing, expired, used by another external id, for another non-human identity, or names a label the registration does not carry", ErrPermissionDenied)
	errNonHumanIdentityKeyUnknown     = fmt.Errorf("%w: the non-human identity has no such key", ErrNotFound)
)

// The operations a person makes on a non-human identity's keys, authorized and
// audited as every operation on a non-human identity is
// (authorizeNonHumanIdentityAction).
var (
	nonHumanIdentityKeyOpListKeys = nonHumanIdentityOperation{audit.EventNonHumanIdentityKeysListed}
	nonHumanIdentityKeyOpStopKey  = nonHumanIdentityOperation{audit.EventNonHumanIdentityKeyRevoked}
)

// NonHumanIdentityKeyRegistration is one RegisterNonHumanIdentityKey request.
// Algorithm is NonHumanIdentityKeyECDSAP256 and PublicKey a DER
// SubjectPublicKeyInfo of a P-256 key; ApprovalID is an approval for
// NonHumanIdentityID whose labels are all among Labels.
type NonHumanIdentityKeyRegistration struct {
	ExternalID  string
	NonHumanIdentityID string
	Labels      map[string]string
	PublicKey   []byte
	Algorithm   string
	ApprovalID  string
}

// NonHumanIdentityKeyService lets a signed-in person approve a non-human
// identity key for a non-human identity, a provisioning service (a service
// holding a non_human_identity_key_provisioner credential) register the key
// with that approval and revoke it, the key's holder exchange a challenge
// signed with it for an access token for the non-human identity, and the
// non-human identity's owner or a project admin see its keys and stop them.
// What the token says of the key always comes from the stored key, and its
// act.sub from the approval.
//
// The rules it shares with every other way a non-human identity gets a token
// are AuthService's, never its own: who may act on a non-human identity
// (authorizeNonHumanIdentityAction), who may grant authority that outlasts a
// session (delegatingPerson) and whether a person is admitted to stand behind
// a non-human identity's token (admitNonHumanIdentityOwner).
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
// configuration, signer, clock and audit log it uses. base is the account and
// key store, read with no session cache in front of it.
func NewNonHumanIdentityKeyService(auth *AuthService, credentials DirectoryCredentialStore, base Repository, reg prometheus.Registerer) (*NonHumanIdentityKeyService, error) {
	if auth == nil || auth.cfg == nil || !auth.cfg.NonHumanIdentityKeysEnabled {
		return nil, ErrNonHumanIdentityKeysDisabled
	}
	if err := auth.cfg.ValidateNonHumanIdentityKeys(); err != nil {
		return nil, err
	}
	if credentials == nil {
		return nil, errors.New("non-human identity keys require the postgres control plane for non_human_identity_key_provisioner credentials")
	}
	if _, ok := base.WithProject(auth.cfg.DefaultProjectID).(NonHumanIdentityKeyRepository); !ok {
		return nil, errors.New("non-human identity keys require the postgres repository")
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
// returns the key id that external id already has when the registration is
// the same.
func (s *NonHumanIdentityKeyService) RegisterNonHumanIdentityKey(ctx context.Context, presentedKey string, input NonHumanIdentityKeyRegistration) (string, error) {
	id, result, err := s.register(ctx, presentedKey, input)
	s.metrics.registered.WithLabelValues(result).Inc()
	return id, err
}

func (s *NonHumanIdentityKeyService) register(ctx context.Context, presentedKey string, input NonHumanIdentityKeyRegistration) (string, string, error) {
	ctx, cred, err := s.provisioner(ctx, presentedKey)
	if err != nil {
		return "", registrationResult(err), err
	}
	if !validOAuthClientID(input.ExternalID) || !validOAuthClientID(input.NonHumanIdentityID) || !validNonHumanIdentityKeyLabels(input.Labels) || !validNonHumanIdentityPublicKey(input.Algorithm, input.PublicKey) {
		return "", "invalid", ErrInvalidArgument
	}
	input.Labels = keptLabels(input.Labels)
	if !validOAuthClientID(input.ApprovalID) {
		return "", "approval_refused", s.refuseApproval(ctx, cred, input)
	}
	nonHumanIdentity, err := s.activeNonHumanIdentity(ctx, input.NonHumanIdentityID)
	if err != nil {
		return "", registrationResult(err), err
	}
	if nonHumanIdentity == nil {
		return "", "invalid", ErrInvalidArgument
	}
	proposal := &NonHumanIdentityKey{ID: rand.Text(), ExternalID: input.ExternalID, NonHumanIdentityID: input.NonHumanIdentityID, Labels: input.Labels, PublicKey: input.PublicKey, Algorithm: input.Algorithm, ApprovalID: input.ApprovalID, NonHumanIdentityOwnerUserID: nonHumanIdentity.OwnerUserID, ProvisionerCredentialID: cred.ID, CreatedAtMs: s.auth.nowMs()}
	stored, err := s.repo(ctx).RegisterNonHumanIdentityKey(ctx, proposal)
	switch {
	case errors.Is(err, ErrAlreadyExists), errors.Is(err, ErrNonHumanIdentityKeyExternalIDRevoked):
		return "", "conflict", ErrNonHumanIdentityKeyConflict
	case errors.Is(err, ErrNonHumanIdentityKeyApprovalRefused):
		return "", "approval_refused", s.refuseApproval(ctx, cred, input)
	case err != nil:
		return "", "error", err
	}
	if stored.ID != proposal.ID {
		if stored.RevokedAtMs != 0 || stored.NonHumanIdentityID != input.NonHumanIdentityID || !maps.Equal(stored.Labels, input.Labels) || stored.Algorithm != input.Algorithm || stored.ApprovalID != input.ApprovalID || !bytes.Equal(stored.PublicKey, input.PublicKey) {
			return "", "conflict", ErrNonHumanIdentityKeyConflict
		}
		return stored.ID, "existing", nil
	}
	fingerprint := sha256.Sum256(stored.PublicKey)
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyRegistered, audit.WithActor(credentialActor(cred)), audit.WithTarget(stored.NonHumanIdentityID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"key_id": stored.ID, "external_id": stored.ExternalID, "labels": stored.Labels, "algorithm": stored.Algorithm, "key_fingerprint": hex.EncodeToString(fingerprint[:]), "approval_id": stored.ApprovalID, "approved_by_user_id": stored.ApprovedByUserID, "non_human_identity_owner_user_id": stored.NonHumanIdentityOwnerUserID}))
	return stored.ID, "created", nil
}

func (s *NonHumanIdentityKeyService) refuseApproval(ctx context.Context, cred *AdminProjectCredential, input NonHumanIdentityKeyRegistration) error {
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyApprovalRefused, audit.WithActor(credentialActor(cred)), audit.WithTarget(input.NonHumanIdentityID), audit.WithSuccess(false), audit.WithDetails(map[string]any{"external_id": input.ExternalID, "labels": input.Labels, "has_approval_id": input.ApprovalID != ""}))
	return errNonHumanIdentityKeyApproval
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

// RevokeNonHumanIdentityKey makes the key registered under externalID stop
// working at deadline, or now when deadline is zero or past, and returns when
// it stops working. A key that already stops sooner keeps its time. An
// external id with no key is ended at once, so that no key can be registered
// under it afterwards, and the time returned is zero.
func (s *NonHumanIdentityKeyService) RevokeNonHumanIdentityKey(ctx context.Context, presentedKey, externalID, reason string, deadline time.Time) (time.Time, error) {
	ctx, cred, err := s.provisioner(ctx, presentedKey)
	if err != nil {
		return time.Time{}, err
	}
	now := s.auth.nowFunc()
	if !validOAuthClientID(externalID) || !validNonHumanIdentityKeyRevocationReason(reason) || deadline.After(now.Add(MaxNonHumanIdentityKeyDrain)) {
		return time.Time{}, ErrInvalidArgument
	}
	at, schedule := now, nonHumanIdentityKeyRevokedImmediately
	if deadline.After(now) {
		at, schedule = deadline, nonHumanIdentityKeyRevokedAtDeadline
	}
	revocation, err := s.repo(ctx).RevokeNonHumanIdentityKey(ctx, externalID, reason, at.UnixMilli(), now.UnixMilli())
	if err != nil {
		return time.Time{}, err
	}
	s.recordRevocation(ctx, revocation, externalID, reason, schedule, audit.WithActor(credentialActor(cred)))
	if revocation.KeyID == "" {
		return time.Time{}, nil
	}
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// recordRevocation counts and audits a revocation that recorded something
// new; by names who made it. The event's target is the key. An external id
// ended before it had a key names none, says so in key_registered, and is
// not counted: no key stopped.
func (s *NonHumanIdentityKeyService) recordRevocation(ctx context.Context, revocation NonHumanIdentityKeyRevocation, externalID, reason, schedule string, by ...audit.Option) {
	if !revocation.Changed {
		return
	}
	details := map[string]any{"external_id": externalID, "reason": reason, "key_registered": revocation.KeyID != ""}
	options := []audit.Option{audit.WithSuccess(true), audit.WithDetails(details)}
	if revocation.KeyID != "" {
		details["revoked_at_ms"] = revocation.StopsAtMs
		options = append(options, audit.WithTarget(revocation.KeyID))
		s.metrics.revoked.WithLabelValues(schedule).Inc()
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyRevoked, append(options, by...)...)
}

// ListNonHumanIdentityKeys returns a page of nonHumanIdentityID's keys,
// revoked ones included, to its owner or a project admin. A project admin's
// look at someone else's non-human identity is recorded; an owner's at their
// own is not, as with their non-human identities.
func (s *NonHumanIdentityKeyService) ListNonHumanIdentityKeys(ctx context.Context, callerID, nonHumanIdentityID, after string, limit int, ip, userAgent string) ([]*NonHumanIdentityKey, error) {
	if limit == 0 {
		limit = defaultNonHumanIdentityKeyListLimit
	}
	if !validOAuthClientID(nonHumanIdentityID) || limit < 1 || limit > MaxNonHumanIdentityKeyListLimit || after != "" && !validOAuthClientID(after) {
		return nil, ErrInvalidArgument
	}
	nonHumanIdentity, err := s.auth.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityKeyOpListKeys, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return nil, err
	}
	keys, err := s.repo(ctx).ListNonHumanIdentityKeys(ctx, nonHumanIdentity.ID, after, limit)
	if err != nil {
		return nil, err
	}
	if nonHumanIdentity.OwnerUserID != callerID {
		s.auth.auditNonHumanIdentityAction(ctx, nonHumanIdentityKeyOpListKeys, callerID, nonHumanIdentity.ID, true, ip, userAgent, nil)
	}
	return keys, nil
}

// StopNonHumanIdentityKey makes keyID, one of nonHumanIdentityID's keys, stop
// working now, for the non-human identity's owner or a project admin, and
// returns when it stopped: now, or the earlier time something else stopped it.
func (s *NonHumanIdentityKeyService) StopNonHumanIdentityKey(ctx context.Context, callerID, nonHumanIdentityID, keyID, ip, userAgent string) (time.Time, error) {
	if !validOAuthClientID(nonHumanIdentityID) || !validOAuthClientID(keyID) {
		return time.Time{}, ErrInvalidArgument
	}
	nonHumanIdentity, err := s.auth.authorizeNonHumanIdentityAction(ctx, nonHumanIdentityKeyOpStopKey, callerID, nonHumanIdentityID, ip, userAgent)
	if err != nil {
		return time.Time{}, err
	}
	repo := s.repo(ctx)
	key, err := repo.GetNonHumanIdentityKey(ctx, keyID)
	if err != nil {
		return time.Time{}, err
	}
	if key == nil || key.NonHumanIdentityID != nonHumanIdentity.ID {
		return time.Time{}, errNonHumanIdentityKeyUnknown
	}
	now := s.auth.nowMs()
	revocation, err := repo.RevokeNonHumanIdentityKey(ctx, key.ExternalID, NonHumanIdentityKeyStopped, now, now)
	if err != nil {
		return time.Time{}, err
	}
	if revocation.KeyID != key.ID {
		return time.Time{}, errNonHumanIdentityKeyUnknown
	}
	s.recordRevocation(ctx, revocation, key.ExternalID, NonHumanIdentityKeyStopped, nonHumanIdentityKeyRevokedImmediately, audit.WithActor(callerID), audit.WithIP(ip), audit.WithUserAgent(userAgent))
	return time.UnixMilli(revocation.StopsAtMs), nil
}

// CreateChallenge issues a single-use challenge for an unrevoked key of the
// request's project.
func (s *NonHumanIdentityKeyService) CreateChallenge(ctx context.Context, keyID string) (*NonHumanIdentityKeyChallenge, error) {
	key, err := s.activeKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	project := s.auth.projectID(ctx)
	now := s.auth.nowMs()
	challenge := &NonHumanIdentityKeyChallenge{ID: rand.Text(), KeyID: key.ID, CreatedAtMs: now, ExpiresAtMs: now + NonHumanIdentityMachineChallengeLifetimeMs}
	message, err := json.Marshal(struct {
		Domain              string `json:"domain"`
		Issuer              string `json:"issuer"`
		Project             string `json:"project"`
		NonHumanIdentityKey string `json:"non_human_identity_key"`
		Operation           string `json:"operation"`
		Nonce               string `json:"nonce"`
		ExpiresAtMs         int64  `json:"expires_at_ms"`
	}{nonHumanIdentityKeyChallengeDomain, s.auth.cfg.JWTIssuer, project, key.ID, nonHumanIdentityKeyExchangeOperation, challenge.ID, challenge.ExpiresAtMs})
	if err != nil {
		return nil, err
	}
	challenge.Message = string(message)
	if err = s.repo(ctx).CreateNonHumanIdentityKeyChallenge(ctx, challenge); err != nil {
		return nil, err
	}
	return challenge, nil
}

// Exchange verifies proof against the key's single-use challenge and issues
// an access token naming the key's non-human identity, external id and labels.
func (s *NonHumanIdentityKeyService) Exchange(ctx context.Context, keyID string, proof NonHumanIdentityMachineProof) (*NonHumanIdentityOAuthTokens, error) {
	key, err := s.activeKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	repo := s.repo(ctx)
	if !validOAuthClientID(proof.ChallengeID) {
		return nil, ErrUnauthenticated
	}
	challenge, err := repo.GetNonHumanIdentityKeyChallenge(ctx, proof.ChallengeID)
	if err != nil {
		return nil, err
	}
	nowMs := s.auth.nowMs()
	if challenge == nil || challenge.KeyID != key.ID || challenge.CreatedAtMs > nowMs || challenge.ExpiresAtMs <= nowMs || !verifyNonHumanIdentityKeySignature(key, []byte(challenge.Message), proof.Signature) {
		return nil, ErrUnauthenticated
	}
	behind, err := s.standingBehind(ctx, key)
	if err != nil {
		return nil, err
	}
	consumed, stopsAtMs, err := repo.ConsumeNonHumanIdentityKeyChallenge(ctx, challenge.ID, key.ID, nowMs)
	if err != nil {
		return nil, err
	}
	if !consumed {
		return nil, ErrUnauthenticated
	}
	expiresAtMs := nowMs + config.NonHumanIdentityAccessSeconds*time.Second.Milliseconds()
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
	claims := jwtpkg.NonHumanIdentityAccessClaims{Sub: key.NonHumanIdentityID, Kind: UserKindNonHuman, Actor: jwtpkg.DelegatedActor{Sub: key.ApprovedByUserID}, Issuer: s.auth.cfg.JWTIssuer, Project: project, Audience: []string{s.auth.cfg.JWTAudience}, ExternalID: key.ExternalID, Labels: key.Labels, IssuedAt: issuedAt, ExpiresAt: expiresAt, JWTID: rand.Text()}
	token, err := s.signer.SignNonHumanIdentityAccessToken(ctx, claims)
	if err != nil {
		return nil, err
	}
	s.auth.audit.Log(ctx, audit.EventNonHumanIdentityKeyTokenIssued, audit.WithActor(key.NonHumanIdentityID), audit.WithTarget(key.ID), audit.WithSuccess(true), audit.WithDetails(map[string]any{"external_id": key.ExternalID, "labels": key.Labels, "approved_by_user_id": key.ApprovedByUserID, "non_human_identity_owner_user_id": key.NonHumanIdentityOwnerUserID}))
	return &NonHumanIdentityOAuthTokens{AccessToken: token, ExpiresIn: uint64(lifetime)}, nil
}

func (s *NonHumanIdentityKeyService) activeKey(ctx context.Context, keyID string) (*NonHumanIdentityKey, error) {
	if !validOAuthClientID(keyID) {
		return nil, ErrUnauthenticated
	}
	key, err := s.repo(ctx).GetNonHumanIdentityKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if key == nil || key.revokedBy(s.auth.nowMs()) {
		return nil, ErrUnauthenticated
	}
	return key, nil
}

// standingBehind refuses a token unless the people key's tokens stand on still
// stand behind them, and returns those people: the non-human identity's owner,
// and the person who approved the key when that is someone else.
//
// The non-human identity must be an active non-human identity that still has
// the owner the approval was given under (key.NonHumanIdentityOwnerUserID): a
// transfer ends the key, whoever approved it, since nothing approved for a
// previous owner carries over. That owner must be admitted as a non-human
// identity's owner is on every other token a non-human identity gets
// (admitNonHumanIdentityOwner). The approver, named as the token's act.sub,
// must still be able to approve (mayApproveNonHumanIdentityKey), so a project
// admin's approval ends when they lose the role, and must be admitted too.
//
// A refusal is ErrUnauthenticated, whatever refused. An admission that could
// not be judged (a managed standing or a project policy that could not be
// read) mints nothing and is returned as it is, to be retried.
func (s *NonHumanIdentityKeyService) standingBehind(ctx context.Context, key *NonHumanIdentityKey) ([]*User, error) {
	ctx, err := s.auth.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, refusedExchange(err)
	}
	nonHumanIdentity, err := s.activeNonHumanIdentity(ctx, key.NonHumanIdentityID)
	if err != nil {
		return nil, err
	}
	if nonHumanIdentity == nil || key.NonHumanIdentityOwnerUserID == "" || nonHumanIdentity.OwnerUserID != key.NonHumanIdentityOwnerUserID {
		return nil, ErrUnauthenticated
	}
	ids := []string{key.NonHumanIdentityOwnerUserID}
	if key.ApprovedByUserID != key.NonHumanIdentityOwnerUserID {
		ids = append(ids, key.ApprovedByUserID)
	}
	behind := make([]*User, 0, len(ids))
	for _, id := range ids {
		person, err := s.accounts(ctx).GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		if !mayApproveNonHumanIdentityKey(person, nonHumanIdentity) {
			return nil, ErrUnauthenticated
		}
		if err := s.auth.admitNonHumanIdentityOwner(ctx, person, ""); err != nil {
			return nil, refusedExchange(err)
		}
		behind = append(behind, person)
	}
	return behind, nil
}

// refusedExchange is an admission error as a non-human identity key exchange
// answers it: a refusal of the person is ErrUnauthenticated, as every
// refusal of the exchange is, and anything else (an admission that could not
// be judged) stays what it was.
func refusedExchange(err error) error {
	if isNonHumanIdentityOAuthAdmissionRefusal(err) {
		return ErrUnauthenticated
	}
	return err
}

// mayApproveNonHumanIdentityKey is the rule every action on a non-human
// identity follows (mayActOnNonHumanIdentity), for approving a non-human
// identity key: an active person who owns the active non-human identity, or a
// project admin.
func mayApproveNonHumanIdentityKey(person, nonHumanIdentity *User) bool {
	return isActivePerson(person) && mayActOnNonHumanIdentity(person, nonHumanIdentity) && isActiveStatus(nonHumanIdentity.Status)
}

// activeNonHumanIdentity returns nonHumanIdentityID's account when it is an
// active non-human identity of the request's project, and nil when it is
// anything else.
func (s *NonHumanIdentityKeyService) activeNonHumanIdentity(ctx context.Context, nonHumanIdentityID string) (*User, error) {
	user, err := s.accounts(ctx).GetUser(ctx, nonHumanIdentityID)
	if err != nil || !user.IsNonHumanIdentity() || !isActiveStatus(user.Status) {
		return nil, err
	}
	return user, nil
}

// validNonHumanIdentityKeyRevocationReason reports whether a provisioning
// service may give reason; NonHumanIdentityKeyStopped is a person's alone.
func validNonHumanIdentityKeyRevocationReason(reason string) bool {
	switch reason {
	case NonHumanIdentityKeyUnenrolled, NonHumanIdentityKeyRetired, NonHumanIdentityKeyRemoved, NonHumanIdentityKeyCompromised:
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
// SubjectPublicKeyInfo of an ECDSA P-256 key, so one key has one stored form.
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

// verifyNonHumanIdentityKeySignature accepts an ASN.1 DER ECDSA signature
// over the message's SHA-256 digest, by a key stored as ECDSA P-256.
func verifyNonHumanIdentityKeySignature(key *NonHumanIdentityKey, message, signature []byte) bool {
	if key.Algorithm != NonHumanIdentityKeyECDSAP256 {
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
