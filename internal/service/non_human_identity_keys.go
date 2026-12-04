package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// nonHumanIdentityKeyNameMaxRunes bounds a key's name.
	nonHumanIdentityKeyNameMaxRunes = 64
	// nonHumanIdentityKeyMinLifetime is the shortest life a key may be given:
	// a key that expires before its runtime has started is a mistake.
	nonHumanIdentityKeyMinLifetime = time.Hour
	// nonHumanIdentityKeyIDBytes is how many random bytes a key id carries.
	nonHumanIdentityKeyIDBytes = 16
)

var (
	// ErrNonHumanIdentityReauthenticationRequired refuses a key enrollment by
	// a human whose sign-in is older than the project's
	// enrollment_reauth_max_age_seconds, or whose session the server no
	// longer holds. Mapped to CodeFailedPrecondition.
	ErrNonHumanIdentityReauthenticationRequired = errors.New("reauthentication_required: sign in again to add a key")
	// ErrNonHumanIdentitySecondFactorRequired refuses a key enrollment by a
	// human whose session was opened without a second factor. Mapped to
	// CodeFailedPrecondition.
	ErrNonHumanIdentitySecondFactorRequired = errors.New("second_factor_required: sign in with a second factor to add a key")
)

// nonHumanIdentityKeyAlgorithms maps each stored algorithm to the alg its
// assertions declare.
var nonHumanIdentityKeyAlgorithms = map[string]string{
	NonHumanIdentityKeyES256: jwt.NonHumanIdentityAlgES256,
	NonHumanIdentityKeyEdDSA: jwt.NonHumanIdentityAlgEdDSA,
}

// storedKeyAlgorithm is the stored algorithm of a JWS alg, and whether it is
// one a key may have.
func storedKeyAlgorithm(jwsAlg string) (string, bool) {
	for stored, alg := range nonHumanIdentityKeyAlgorithms {
		if alg == jwsAlg {
			return stored, true
		}
	}
	return "", false
}

// NonHumanIdentityKeyRequest is a key to add to a non-human identity.
type NonHumanIdentityKeyRequest struct {
	IdentityID string
	Name       string
	// Algorithm is NonHumanIdentityKeyES256 or NonHumanIdentityKeyEdDSA.
	Algorithm string
	// PublicKey is the key's DER SubjectPublicKeyInfo.
	PublicKey []byte
	// ExpiresAt is when it stops working; zero asks for the project's
	// longest.
	ExpiresAt time.Time
}

// validateNonHumanIdentityKey checks a key's name, algorithm and public key,
// and returns its name trimmed.
func validateNonHumanIdentityKey(name, algorithm string, publicKey []byte) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > nonHumanIdentityKeyNameMaxRunes || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: name must be 1 to %d characters without controls", ErrInvalidArgument, nonHumanIdentityKeyNameMaxRunes)
	}
	alg, ok := nonHumanIdentityKeyAlgorithms[algorithm]
	if !ok {
		return "", fmt.Errorf("%w: algorithm must be ES256 or EdDSA", ErrInvalidArgument)
	}
	if _, err := jwt.ParseNonHumanIdentityPublicKey(publicKey, alg); err != nil {
		return "", fmt.Errorf("%w: public_key is not a DER SubjectPublicKeyInfo of its algorithm in canonical form", ErrInvalidArgument)
	}
	return name, nil
}

// keyLifetime is how long a key asked to expire at expiresAt lives: the
// project's longest when expiresAt is zero, else the time until it, which
// must be at least an hour and no more than the longest.
func (s *AuthService) keyLifetime(ctx context.Context, expiresAt time.Time) (time.Duration, error) {
	longest := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).keyMaxLifetime()
	if expiresAt.IsZero() {
		return longest, nil
	}
	lifetime := expiresAt.Sub(time.UnixMilli(s.nowMs()))
	if lifetime < nonHumanIdentityKeyMinLifetime || lifetime > longest {
		return 0, fmt.Errorf("%w: expires_at must be between an hour and %d days ahead", ErrInvalidArgument, int(longest/(hoursPerDay*time.Hour)))
	}
	return lifetime, nil
}

// requireEnrollmentSession holds a human's, a platform admin's or a console
// member's key enrollment to the one approval a human gives (ADR-0025, G2),
// beyond the recovery hold every change is held to
// (admitNonHumanIdentityCaller): a session the store still holds, a sign-in
// within the project's enrollment_reauth_max_age_seconds, and a second factor
// proved on that session. The admin secret, a machine credential, is held to
// none of them; a platform admin's session was already checked by authorize,
// and is held here to the project's window too, the stricter of the two
// applying. A console member's session is read by the console service
// (requireConsoleEnrollment).
func (s *AuthService) requireEnrollmentSession(ctx context.Context, c NonHumanIdentityCaller, op nonHumanIdentityOperation, identityID string) error {
	if c.isOperator() && c.operator.staff == nil {
		return nil
	}
	maxAge := nonHumanIdentitiesConfig(ProjectScopeFromContext(ctx)).enrollmentReauthMaxAge()
	refuse := func(step string, err error) error {
		s.auditNonHumanIdentityAction(ctx, op, c, identityID, false, map[string]any{"step": step})
		return err
	}
	if c.isOperator() {
		if !signedInWithin(time.UnixMilli(s.nowMs()), c.SignIn.AuthTimeSec, maxAge) {
			return refuse("stale_sign_in", ErrNonHumanIdentityReauthenticationRequired)
		}
		return nil
	}
	if c.isConsole() {
		return s.requireConsoleEnrollment(ctx, c, op, identityID, maxAge)
	}
	if c.SignIn.SessionID == "" {
		return refuse("no_session", ErrNonHumanIdentityReauthenticationRequired)
	}
	session, err := s.repo(ctx).GetSessionBySid(ctx, c.SignIn.SessionID)
	if err != nil {
		return fmt.Errorf("read the caller's session: %w", err)
	}
	if session == nil || session.RevokedAtMs != 0 || session.UserID != c.UserID || s.sessionPastLife(ctx, session) {
		return refuse("session_ended", ErrNonHumanIdentityReauthenticationRequired)
	}
	if !signedInWithin(time.UnixMilli(s.nowMs()), c.SignIn.AuthTimeSec, maxAge) {
		return refuse("stale_sign_in", ErrNonHumanIdentityReauthenticationRequired)
	}
	if !session.SecondFactor {
		return refuse("no_second_factor", ErrNonHumanIdentitySecondFactorRequired)
	}
	return nil
}

// requireConsoleEnrollment holds a console account to the same approval a
// human of the project gives, on the evidence the console service read from
// the developer project's store, where the console session lives: the session
// is live, it proved a second factor, and the sign-in is within the stricter
// of the project's enrollment window and the console's own reauthentication
// window. The recovery hold was checked by the console service as well.
func (s *AuthService) requireConsoleEnrollment(ctx context.Context, c NonHumanIdentityCaller, op nonHumanIdentityOperation, identityID string, projectWindow time.Duration) error {
	refuse := func(step string, err error) error {
		s.auditNonHumanIdentityAction(ctx, op, c, identityID, false, map[string]any{"step": step})
		return err
	}
	console := c.console
	if !console.sessionLive {
		return refuse("session_ended", ErrNonHumanIdentityReauthenticationRequired)
	}
	window := min(projectWindow, console.reauthMaxAge)
	if !signedInWithin(time.UnixMilli(s.nowMs()), c.SignIn.AuthTimeSec, window) {
		return refuse("stale_sign_in", ErrNonHumanIdentityReauthenticationRequired)
	}
	if !console.secondFactor {
		return refuse("no_second_factor", ErrNonHumanIdentitySecondFactorRequired)
	}
	return nil
}

var nonHumanIdentityOpAddKey = nonHumanIdentityOperation{event: audit.EventNonHumanIdentityKeyAdded}

// AddNonHumanIdentityKey adds a key a non-human identity will sign in with:
// the one approval a human gives. Its owner, a project admin or the operator
// may add one (authorizeNonHumanIdentity), a human only from an enrollment
// session (requireEnrollmentSession). The identity must be active. The owner
// is emailed when someone else added it.
//
// Every caller is admitted against the owner the identity had when it was
// read, and the store stores the key only while that is still its owner: an
// enrollment an ownership change overtook is refused as any other call the
// caller has no authority for, and one the change follows is ended by it.
func (s *AuthService) AddNonHumanIdentityKey(ctx context.Context, c NonHumanIdentityCaller, req NonHumanIdentityKeyRequest) (*NonHumanIdentityKey, error) {
	ctx, err := s.activeProjectPolicyContext(ctx)
	if err != nil {
		return nil, err
	}
	op := nonHumanIdentityOpAddKey
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, req.IdentityID)
	if err != nil {
		return nil, err
	}
	if err := s.requireEnrollmentSession(ctx, c, op, identity.ID); err != nil {
		return nil, err
	}
	if err := s.requireReach(ctx, op, authority, identity); err != nil {
		return nil, err
	}
	if !isActiveStatus(identity.Status) {
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "identity_inactive"})
		return nil, fmt.Errorf("%w: the non-human identity is %s", ErrAccountNotActive, identity.Status)
	}
	name, err := validateNonHumanIdentityKey(req.Name, req.Algorithm, req.PublicKey)
	if err != nil {
		return nil, err
	}
	lifetime, err := s.keyLifetime(ctx, req.ExpiresAt)
	if err != nil {
		return nil, err
	}
	store := s.repo(ctx)
	key, err := store.AddNonHumanIdentityKey(ctx, &NonHumanIdentityKey{
		ID: randomToken(nonHumanIdentityKeyIDBytes), IdentityID: identity.ID, Name: name,
		Algorithm: req.Algorithm, PublicKey: req.PublicKey, CreatedBy: c.actorID(),
	}, identity.OwnerUserID, lifetime)
	switch {
	case errors.Is(err, ErrNonHumanIdentityOwnerChanged):
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "owner_changed"})
		return nil, errNonHumanIdentityRefused
	case errors.Is(err, ErrNonHumanIdentityKeyLimit):
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "key_limit"})
		return nil, err
	case errors.Is(err, ErrAlreadyExists):
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, false, map[string]any{"step": "key_exists"})
		return nil, fmt.Errorf("%w: the project already holds that public key", ErrAlreadyExists)
	case err != nil:
		return nil, fmt.Errorf("add key: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, map[string]any{
		"key_id": key.ID, "algorithm": key.Algorithm, "fingerprint": key.Fingerprint(), "expires_at_ms": key.ExpiresAtMs,
	})
	if !authority.owns(identity) {
		s.notifyNonHumanIdentityOwner(ctx, identity, accountNotice{
			op:       "non_human_identity_key_added_notice",
			headline: "A key was added to a non-human identity you own",
			detail: fmt.Sprintf("A key named %q (fingerprint %s) was added to %s. It can sign in as that identity until %s.",
				key.Name, key.Fingerprint(), identity.Name, time.UnixMilli(key.ExpiresAtMs).UTC().Format(time.RFC1123)),
			advice: "If you did not expect this, revoke the key and review who manages the identity.",
		})
	}
	return key, nil
}

// ListNonHumanIdentityKeys returns an identity's keys, those that have
// stopped included until the sweep deletes them, newest first.
func (s *AuthService) ListNonHumanIdentityKeys(ctx context.Context, c NonHumanIdentityCaller, identityID string) ([]*NonHumanIdentityKey, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentityKeysListed, read: true}
	authority, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	store := s.repo(ctx)
	keys, err := store.ListNonHumanIdentityKeys(ctx, identity.ID)
	if err != nil {
		return nil, fmt.Errorf("list keys: %w", err)
	}
	if !authority.owns(identity) {
		s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, nil)
	}
	return keys, nil
}

// RevokeNonHumanIdentityKey stops one of an identity's keys at once, for
// reason (NonHumanIdentityKeyRevoked or NonHumanIdentityKeyCompromised), and
// ends the sessions it opened. A key that has stopped keeps its time and
// reason.
func (s *AuthService) RevokeNonHumanIdentityKey(ctx context.Context, c NonHumanIdentityCaller, identityID, keyID, reason string) (*NonHumanIdentityKey, error) {
	op := nonHumanIdentityOperation{event: audit.EventNonHumanIdentityKeyRevoked}
	if reason == "" {
		reason = NonHumanIdentityKeyRevoked
	}
	if reason != NonHumanIdentityKeyRevoked && reason != NonHumanIdentityKeyCompromised {
		return nil, fmt.Errorf("%w: reason must be revoked or compromised", ErrInvalidArgument)
	}
	_, identity, err := s.authorizeNonHumanIdentity(ctx, op, c, identityID)
	if err != nil {
		return nil, err
	}
	store := s.repo(ctx)
	revocation, err := store.RevokeNonHumanIdentityKey(ctx, identity.ID, strings.TrimSpace(keyID), reason)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: the identity has no such key", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("revoke key: %w", err)
	}
	s.auditNonHumanIdentityAction(ctx, op, c, identity.ID, true, map[string]any{
		"key_id": revocation.Key.ID, "reason": reason, "unchanged": !revocation.Changed, "sessions_ended": len(revocation.EndedSessions),
	})
	return revocation.Key, nil
}

// notifyNonHumanIdentityOwner mails notice to the human who owns identity.
// Best-effort, off the request, like every account notice: an owner who is
// gone or has no address is not told, and the change stands.
func (s *AuthService) notifyNonHumanIdentityOwner(ctx context.Context, identity *User, notice accountNotice) {
	if identity.OwnerUserID == "" {
		return
	}
	owner, err := s.repo(ctx).GetUser(ctx, identity.OwnerUserID)
	if err != nil || owner == nil || owner.IsNonHumanIdentity() {
		return
	}
	s.notifyAccountAddresses(ctx, owner, nil, "", notice)
}
