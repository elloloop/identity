package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

var (
	// ErrNonHumanIdentityAssertionRefused is every refusal of a non-human
	// identity's assertion: the caller learns only that it was refused, and
	// the audit log records why. Mapped to CodeUnauthenticated.
	ErrNonHumanIdentityAssertionRefused = errors.New("non-human identity assertion refused")
	// ErrNonHumanIdentityRateLimited refuses an identity that has signed in,
	// renewed or rotated too often in the window. Mapped to
	// CodeResourceExhausted.
	ErrNonHumanIdentityRateLimited = errors.New("too many attempts for this non-human identity")
	// ErrNonHumanIdentitySelfRotationOff refuses a rotation in a project
	// whose self_rotation is off. Mapped to CodeFailedPrecondition.
	ErrNonHumanIdentitySelfRotationOff = errors.New("self_rotation_off: the project does not let an identity rotate its own keys")
	// ErrNonHumanIdentityRotatedRecently refuses a second rotation within
	// NonHumanIdentityRotationInterval. Mapped to CodeFailedPrecondition.
	ErrNonHumanIdentityRotatedRecently = errors.New("rotated_recently: the identity rotated a key less than a day ago")
)

// Why an assertion was refused, as the audit log records it, beside the
// store's refusals (NonHumanIdentityRefusal).
const (
	nonHumanIdentityRefusedMalformed       = "malformed"
	nonHumanIdentityRefusedInvalid         = "assertion_invalid"
	nonHumanIdentityRefusedNetwork         = "network_not_allowed"
	nonHumanIdentityRefusedSessionClaim    = "session_claim"
	nonHumanIdentityRefusedTenant          = "tenant_not_member"
	nonHumanIdentityRefusedTenantChanging  = "tenant_concurrent_change"
	nonHumanIdentityRefusedNotActive       = "identity_not_active"
	nonHumanIdentityRefusedKeyNotLive      = "key_not_live"
	nonHumanIdentityRefusedSessionEnded    = "session_ended"
	nonHumanIdentityRefusedRateLimited     = "rate_limited"
	nonHumanIdentityRefusedNewKeyMalformed = "new_key_invalid"
)

// NonHumanIdentityLimiter bounds how often one identity signs in, renews or
// rotates, per window. middleware.FixedWindowLimiter is one.
type NonHumanIdentityLimiter interface {
	Allow(key string, now time.Time) bool
}

// WithNonHumanIdentityLimiter wires the per-identity limit and returns the
// service for chaining. Without one every attempt is refused: the limit is
// a guardrail, not an option.
func (s *AuthService) WithNonHumanIdentityLimiter(l NonHumanIdentityLimiter) *AuthService {
	s.nonHumanIdentityLimiter = l
	return s
}

// NonHumanIdentityToken is what a sign-in and a renewal return: an access
// token, how many seconds it lasts, and the session it belongs to.
type NonHumanIdentityToken struct {
	AccessToken string
	ExpiresIn   int32
	Session     *NonHumanIdentitySession
}

// acceptedAssertion is an assertion whose signature verified under one of
// the identity's keys, and which every check the store does not make has
// passed.
type acceptedAssertion struct {
	claims   *jwt.NonHumanIdentityAssertion
	key      *NonHumanIdentityKey
	identity *User
	store    NonHumanIdentityRepository
}

// use is the assertion as the store judges it.
func (a acceptedAssertion) use() NonHumanIdentityAssertionUse { return useOf(a.claims, a.key) }

// useOf is the use of the assertion claims that key signed: the key's
// identity, the key, the one-time id and the window, the later of iat and
// nbf to exp.
func useOf(claims *jwt.NonHumanIdentityAssertion, key *NonHumanIdentityKey) NonHumanIdentityAssertionUse {
	notBefore := max(claims.IssuedAt, claims.NotBefore)
	return NonHumanIdentityAssertionUse{
		IdentityID: key.IdentityID, KeyID: key.ID, JWTID: claims.JWTID,
		NotBeforeMs: notBefore * time.Second.Milliseconds(), ExpiresAtMs: claims.ExpiresAt * time.Second.Milliseconds(),
	}
}

// allowNonHumanIdentity charges one attempt to identityID's limit and
// reports whether it is within it. Without a limiter nothing is allowed: the
// limit is a guardrail, not an option.
func (s *AuthService) allowNonHumanIdentity(ctx context.Context, identityID string) bool {
	return s.nonHumanIdentityLimiter != nil && s.nonHumanIdentityLimiter.Allow(s.projectID(ctx)+"\x00"+identityID, time.UnixMilli(s.nowMs()))
}

// chargeNonHumanIdentity charges an assertion the store has just accepted to
// its identity's limit, and refuses it past the limit. Its one-time id stays
// spent: the identity's runtime signs a new assertion when it next may.
func (s *AuthService) chargeNonHumanIdentity(ctx context.Context, op audit.EventType, a acceptedAssertion, ip, userAgent string) error {
	if s.allowNonHumanIdentity(ctx, a.identity.ID) {
		return nil
	}
	_ = s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedRateLimited, ip, userAgent)
	return ErrNonHumanIdentityRateLimited
}

// refuseAssertion records a refused assertion, with the identity it named
// when there was one, and returns the one refusal the caller is told.
func (s *AuthService) refuseAssertion(ctx context.Context, step audit.EventType, identityID, reason, ip, userAgent string) error {
	s.audit.Log(ctx, audit.EventNonHumanIdentitySignInRefused,
		audit.WithActor(identityID), audit.WithTarget(identityID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(false),
		audit.WithDetails(map[string]any{"reason": reason, "operation": string(step)}))
	return ErrNonHumanIdentityAssertionRefused
}

// verifyAssertion runs every check of an assertion of type typ that the
// store does not make. The key its kid names must be its subject's, the
// algorithm is the stored key's, never the header's, and nothing the
// unverified read returns is trusted but to find that key. Once the
// signature verifies, the key must work and the assertion's window must hold
// on the service's clock, and the identity must be allowed to call from ip.
// None of this charges the identity's attempt limit: only an assertion the
// store accepts does (chargeNonHumanIdentity), so an assertion that anyone
// saw once, replayed or expired, cannot spend the identity's own budget.
func (s *AuthService) verifyAssertion(ctx context.Context, op audit.EventType, compact, typ, ip, userAgent string) (acceptedAssertion, error) {
	if !s.cfg.NonHumanIdentitiesEnabled {
		return acceptedAssertion{}, ErrNonHumanIdentitiesDisabled
	}
	store := s.repo(ctx)
	unverified, err := jwt.ReadNonHumanIdentityAssertion(compact)
	if err != nil {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, "", nonHumanIdentityRefusedMalformed, ip, userAgent)
	}
	key, err := store.GetNonHumanIdentityKey(ctx, unverified.KeyID)
	if err != nil {
		return acceptedAssertion{}, fmt.Errorf("read key: %w", err)
	}
	if key == nil || key.IdentityID != unverified.Subject {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, "", string(NonHumanIdentityRefusedKeyUnknown), ip, userAgent)
	}
	alg := nonHumanIdentityKeyAlgorithms[key.Algorithm]
	audience := jwt.NonHumanIdentityAudience(s.cfg.JWTIssuer, s.projectID(ctx))
	claims, err := jwt.VerifyNonHumanIdentityAssertion(compact, typ, audience, key.PublicKey, alg)
	if err != nil {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, key.IdentityID, nonHumanIdentityRefusedInvalid, ip, userAgent)
	}
	nowMs := s.nowMs()
	if !key.WorksAt(nowMs) {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, key.IdentityID, string(NonHumanIdentityRefusedKeyStopped), ip, userAgent)
	}
	if !useOf(claims, key).Within(nowMs) {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, key.IdentityID, string(NonHumanIdentityRefusedOutsideWindow), ip, userAgent)
	}
	identity, err := store.GetUser(ctx, key.IdentityID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return acceptedAssertion{}, fmt.Errorf("read identity: %w", err)
	}
	if !identity.IsNonHumanIdentity() {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, key.IdentityID, string(NonHumanIdentityRefusedKeyUnknown), ip, userAgent)
	}
	states, err := store.GetNonHumanIdentityStates(ctx, []string{identity.ID})
	if err != nil {
		return acceptedAssertion{}, fmt.Errorf("read identity state: %w", err)
	}
	if !networkAllows(states[identity.ID].AllowedNetworks, ip) {
		return acceptedAssertion{}, s.refuseAssertion(ctx, op, identity.ID, nonHumanIdentityRefusedNetwork, ip, userAgent)
	}
	return acceptedAssertion{claims: claims, key: key, identity: identity, store: store}, nil
}

// networkAllows reports whether an identity confined to networks may call
// from ip, the client address the server resolved through its trusted
// proxies. No networks allow any address; with any, an address that is
// missing or unreadable is refused.
func networkAllows(networks []string, ip string) bool {
	if len(networks) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// SignInNonHumanIdentity signs a non-human identity in on an assertion of
// its own key (ADR-0025): it opens a session under the session policy then
// in force and returns an access token. There is no refresh token.
func (s *AuthService) SignInNonHumanIdentity(ctx context.Context, compact, ip, userAgent string) (*NonHumanIdentityToken, error) {
	op := audit.EventNonHumanIdentitySignedIn
	a, err := s.verifyAssertion(ctx, op, compact, jwt.NonHumanIdentityAssertionType, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if a.claims.SessionID != "" {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedSessionClaim, ip, userAgent)
	}
	if a.claims.Tenant != "" {
		member, err := s.nonHumanIdentityInTenant(ctx, a.identity, a.claims.Tenant)
		if err != nil {
			return nil, err
		}
		if !member {
			return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedTenant, ip, userAgent)
		}
	}
	refusal, err := a.store.UseNonHumanIdentityAssertion(ctx, a.use())
	if err != nil {
		return nil, fmt.Errorf("use assertion: %w", err)
	}
	if refusal != NonHumanIdentityAccepted {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
	}
	if err := s.chargeNonHumanIdentity(ctx, op, a, ip, userAgent); err != nil {
		return nil, err
	}
	limits, err := s.nonHumanIdentitySessionLimits(ctx, a.claims.Tenant)
	if err != nil {
		return nil, err
	}
	session, err := a.store.CreateNonHumanIdentitySession(ctx, &NonHumanIdentitySession{
		SID: generateSessionID(), IdentityID: a.identity.ID, KeyID: a.key.ID, TenantID: a.claims.Tenant,
		IPAddress: ip, UserAgent: truncate(userAgent, maxStoredUserAgentBytes),
	}, limits)
	if errors.Is(err, ErrNonHumanIdentityTenantRefused) {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedTenant, ip, userAgent)
	}
	if errors.Is(err, ErrNonHumanIdentityTenantChanging) {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedTenantChanging, ip, userAgent)
	}
	if errors.Is(err, ErrNonHumanIdentityNotActive) {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedNotActive, ip, userAgent)
	}
	if errors.Is(err, ErrNonHumanIdentityKeyNotLive) {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedKeyNotLive, ip, userAgent)
	}
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	token, err := s.nonHumanIdentityToken(ctx, a.identity, session)
	if err != nil {
		return nil, err
	}
	s.audit.Log(ctx, op, audit.WithActor(a.identity.ID), audit.WithTarget(a.identity.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"key_id": a.key.ID, "session_id": session.SID, "tenant_id": session.TenantID}))
	return token, nil
}

// RenewNonHumanIdentitySession extends a live session of the identity on a
// new assertion that names it, and returns a new access token for it. The
// session must be within the deadlines it opened under.
func (s *AuthService) RenewNonHumanIdentitySession(ctx context.Context, compact, ip, userAgent string) (*NonHumanIdentityToken, error) {
	op := audit.EventNonHumanIdentitySessionRenewed
	a, err := s.verifyAssertion(ctx, op, compact, jwt.NonHumanIdentityAssertionType, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if a.claims.SessionID == "" {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedSessionClaim, ip, userAgent)
	}
	refusal, err := a.store.UseNonHumanIdentityAssertion(ctx, a.use())
	if err != nil {
		return nil, fmt.Errorf("use assertion: %w", err)
	}
	if refusal != NonHumanIdentityAccepted {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
	}
	if err := s.chargeNonHumanIdentity(ctx, op, a, ip, userAgent); err != nil {
		return nil, err
	}
	session, err := a.store.RenewNonHumanIdentitySession(ctx, a.identity.ID, a.claims.SessionID)
	if err != nil {
		return nil, fmt.Errorf("renew session: %w", err)
	}
	if session == nil {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedSessionEnded, ip, userAgent)
	}
	// A session in a tenant lasts only while the identity is an active
	// member of it: a suspension or removal since the sign-in ends it here,
	// whatever ended or failed to end it then.
	if session.TenantID != "" {
		member, err := s.nonHumanIdentityInTenant(ctx, a.identity, session.TenantID)
		if err != nil {
			return nil, err
		}
		if !member {
			if _, err := a.store.RevokeNonHumanIdentitySessions(ctx, a.identity.ID, session.SID); err != nil {
				return nil, fmt.Errorf("end session: %w", err)
			}
			return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedTenant, ip, userAgent)
		}
	}
	token, err := s.nonHumanIdentityToken(ctx, a.identity, session)
	if err != nil {
		return nil, err
	}
	s.audit.Log(ctx, op, audit.WithActor(a.identity.ID), audit.WithTarget(a.identity.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{"key_id": a.key.ID, "session_id": session.SID}))
	return token, nil
}

// RotateNonHumanIdentityKey adds an identity's next key on the word of a key
// it holds now: an assertion of type non-human-identity-rotation+jwt that
// carries the new key. Once a day at most, while the project's
// self_rotation is on, and never past two keys that work; the signing key
// then works for the project's rotation_overlap_hours more. The owner is
// emailed.
func (s *AuthService) RotateNonHumanIdentityKey(ctx context.Context, compact, ip, userAgent string) (*NonHumanIdentityKeyRotated, error) {
	op := audit.EventNonHumanIdentityKeyRotated
	a, err := s.verifyAssertion(ctx, op, compact, jwt.NonHumanIdentityRotationType, ip, userAgent)
	if err != nil {
		return nil, err
	}
	cfg := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx))
	if !cfg.selfRotation() {
		_ = s.refuseAssertion(ctx, op, a.identity.ID, "self_rotation_off", ip, userAgent)
		return nil, ErrNonHumanIdentitySelfRotationOff
	}
	algorithm, ok := storedKeyAlgorithm(a.claims.NewKey.Algorithm)
	if !ok {
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedNewKeyMalformed, ip, userAgent)
	}
	name, err := validateNonHumanIdentityKey(a.claims.NewKey.Name, algorithm, a.claims.NewKey.PublicKey)
	if err != nil {
		_ = s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedNewKeyMalformed, ip, userAgent)
		return nil, err
	}
	rotated, refusal, err := a.store.RotateNonHumanIdentityKey(ctx, NonHumanIdentityKeyRotation{
		Use: a.use(),
		Next: &NonHumanIdentityKey{
			ID: randomToken(nonHumanIdentityKeyIDBytes), IdentityID: a.identity.ID, Name: name,
			Algorithm: algorithm, PublicKey: a.claims.NewKey.PublicKey, CreatedBy: a.identity.ID,
		},
		Lifetime: cfg.keyMaxLifetime(),
		Overlap:  cfg.rotationOverlap(),
		Admit:    func() bool { return s.allowNonHumanIdentity(ctx, a.identity.ID) },
	})
	if err != nil {
		return nil, fmt.Errorf("rotate key: %w", err)
	}
	switch refusal {
	case NonHumanIdentityAccepted:
	case NonHumanIdentityRefusedRotatedRecently:
		_ = s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
		return nil, ErrNonHumanIdentityRotatedRecently
	case NonHumanIdentityRefusedKeyLimit:
		_ = s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
		return nil, ErrNonHumanIdentityKeyLimit
	case NonHumanIdentityRefusedKeyExists:
		_ = s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
		return nil, fmt.Errorf("%w: the project already holds that public key", ErrAlreadyExists)
	case NonHumanIdentityRefusedRateLimited:
		_ = s.refuseAssertion(ctx, op, a.identity.ID, nonHumanIdentityRefusedRateLimited, ip, userAgent)
		return nil, ErrNonHumanIdentityRateLimited
	default:
		return nil, s.refuseAssertion(ctx, op, a.identity.ID, string(refusal), ip, userAgent)
	}
	s.audit.Log(ctx, op, audit.WithActor(a.identity.ID), audit.WithTarget(a.identity.ID),
		audit.WithIP(ip), audit.WithUserAgent(userAgent), audit.WithSuccess(true),
		audit.WithDetails(map[string]any{
			"key_id": rotated.Next.ID, "fingerprint": rotated.Next.Fingerprint(),
			"previous_key_id": rotated.Previous.ID, "previous_expires_at_ms": rotated.Previous.ExpiresAtMs,
		}))
	s.notifyNonHumanIdentityOwner(ctx, a.identity, accountNotice{
		op:       "non_human_identity_key_rotated_notice",
		headline: "A non-human identity you own rotated its key",
		detail: fmt.Sprintf("%s added a key named %q (fingerprint %s), signed by its key %q, which stops working at %s.",
			a.identity.Name, rotated.Next.Name, rotated.Next.Fingerprint(), rotated.Previous.Name,
			time.UnixMilli(rotated.Previous.ExpiresAtMs).UTC().Format(time.RFC1123)),
		advice: "If the identity was not due to rotate, its key may have been stolen: revoke both keys and enroll a new one.",
	})
	return rotated, nil
}

// nonHumanIdentityInTenant reports whether identity is an active member of
// tenantID, as a human selecting a tenant must be.
func (s *AuthService) nonHumanIdentityInTenant(ctx context.Context, identity *User, tenantID string) (bool, error) {
	if s.tenantSelection == nil {
		return false, nil
	}
	tenant, err := s.tenantSelection.GetActiveTenantForUser(ctx, s.projectID(ctx), tenantID, identity.ID, "")
	if err != nil {
		return false, fmt.Errorf("read tenant membership: %w", err)
	}
	return tenant != nil, nil
}

// nonHumanIdentitySessionLimits is the session policy a session that signs
// in to tenantID (or to none) opens under: the timeouts of that tenant's
// login policy where it sets them, and the refresh-token lifetime as the
// idle timeout where nothing sets one, since that bounds a human's idle
// session. A policy that cannot be read refuses the sign-in rather than open
// a session without its limits.
func (s *AuthService) nonHumanIdentitySessionLimits(ctx context.Context, tenantID string) (NonHumanIdentitySessionLimits, error) {
	limits := NonHumanIdentitySessionLimits{Idle: s.cfg.RefreshExpiry()}
	if tenantID == "" || s.governance == nil || s.governance.Policies == nil {
		return limits, nil
	}
	policy, err := s.governance.Policies.GetLoginPolicy(ctx, s.projectID(ctx), tenantID)
	if err != nil {
		return limits, fmt.Errorf("%w: reading the tenant's login policy: %s", ErrServiceUnavailable, err.Error())
	}
	if policy == nil {
		return limits, nil
	}
	if policy.SessionIdleTimeoutSeconds > 0 {
		limits.Idle = time.Duration(policy.SessionIdleTimeoutSeconds) * time.Second
	}
	limits.Absolute = time.Duration(policy.SessionAbsoluteTimeoutSeconds) * time.Second
	return limits, nil
}

// nonHumanIdentityToken mints the access token of identity's session: the
// profile a human's has, kind non-human, the session's sid and tenant, and
// the project's access_token_seconds.
func (s *AuthService) nonHumanIdentityToken(ctx context.Context, identity *User, session *NonHumanIdentitySession) (*NonHumanIdentityToken, error) {
	claims := s.accessTokenClaims(ctx, identity, session.CreatedAtMs)
	claims.SID = session.SID
	if session.TenantID != "" {
		claims.Tenant = session.TenantID
	}
	lifetime := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).accessTokenLifetime()
	token, err := s.signer.SignAccessToken(ctx, claims, lifetime)
	if err != nil {
		return nil, fmt.Errorf("creating access token: %w", err)
	}
	return &NonHumanIdentityToken{AccessToken: token, ExpiresIn: secondsToInt32(int(lifetime / time.Second)), Session: session}, nil
}
