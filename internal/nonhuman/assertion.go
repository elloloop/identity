package nonhuman

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// accepted is an assertion that holds: what it says, who signed it, with which key, under which policy and when. entrance
// is that of the company it is about, and the zero one with an empty tenantID where it is about none.
type accepted struct {
	policy   Policy
	claims   *jwt.NonHumanIdentityAssertion
	who      store.NonHumanAccount
	key      identity.NonHumanKey
	tenantID string
	entrance entrance
	atMs     int64
}

// attempt is what somebody tries with an assertion: of which type it must be, how the audit list calls it, whether it
// changes the identity, which then is locked for it alone, and which company it is about.
type attempt struct {
	typ    string
	step   audit.EventType
	alone  bool
	tenant func(ctx context.Context, claims *jwt.NonHumanIdentityAssertion, who store.NonHumanAccount) (string, error)
}

// signed runs do for the program that signed an assertion, once everything about the assertion holds. do returns a
// reason where it refuses: then what it wrote stays, as an ended session must, and the caller is told no more than that
// it was refused. An error of do or of the database undoes everything, the use of the assertion too.
//
// The signature is checked before the transaction begins, as it takes time and needs no lock.
func (s *Service) signed(ctx context.Context, compact string, what attempt, do func(ctx context.Context, a accepted) (refusal.Reason, error)) error {
	policy, err := s.policyNow(ctx, SurfaceOwn, ActionRead)
	if err != nil {
		return err
	}
	claims, key, reason, err := s.verified(ctx, compact, what.typ)
	if err != nil {
		return err
	}
	if reason != "" {
		if err := s.turnedAway(ctx, what.step, key.IdentityID, "", reason); err != nil {
			return err
		}
		return answer(reason)
	}
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		a := accepted{policy: policy, claims: claims, key: key}
		var err error
		if reason, err = s.used(ctx, what, &a, do); err != nil || reason == "" {
			return err
		}
		// A stranger's program writes nothing into a company's list.
		var tenantID string
		if a.entrance.standing.PlaceStatus != "" {
			tenantID = a.tenantID
		}
		return s.turnedAway(ctx, what.step, key.IdentityID, tenantID, reason)
	})
	if err != nil {
		return err
	}
	if reason != "" {
		return answer(reason)
	}
	return nil
}

// used uses an assertion whose signature held, and runs do on it. It returns why it was refused, or "". Whatever it
// wrote before a reason is to stay.
//
// A try is counted only once the assertion was used for the first time. So somebody who only saw an assertion once
// cannot use up the identity's tries.
func (s *Service) used(ctx context.Context, what attempt, a *accepted, do func(ctx context.Context, a accepted) (refusal.Reason, error)) (refusal.Reason, error) {
	if reason, err := s.hold(ctx, what, a); err != nil || reason != "" {
		return reason, err
	}
	projectID := identity.ProjectOf(ctx).ID
	first, err := s.d.Assertions.Use(ctx, store.NonHumanAssertion{
		ProjectID:   projectID,
		IdentityID:  a.who.ID,
		JTI:         a.claims.JWTID,
		ExpiresAtMs: a.claims.ExpiresAt * int64(time.Second/time.Millisecond),
	})
	if err != nil {
		return "", fmt.Errorf("using an assertion of a non-human identity: %w", err)
	}
	if !first {
		return refusal.Replayed, nil
	}
	if !s.d.Limiter.Allow(projectID+"\x00"+a.who.ID, time.UnixMilli(a.atMs)) {
		return refusal.RateLimited, nil
	}
	if reason, err := do(ctx, *a); err != nil || reason != "" {
		return reason, err
	}
	if err := s.d.Keys.Used(ctx, projectID, a.key.ID, a.atMs); err != nil {
		return "", fmt.Errorf("writing when a key of a non-human identity was used: %w", err)
	}
	if err := s.d.Accounts.Active(ctx, projectID, a.who.ID, a.atMs, false); err != nil {
		return "", fmt.Errorf("writing when a non-human identity was active: %w", err)
	}
	return "", nil
}

// hold locks what an assertion is about, reads the door of its company, and says why the assertion does not count now,
// or "". So a key that is revoked or an identity that is suspended at this moment is seen here, or else ends what the
// assertion opens.
//
// The identity is locked first and the key last: whoever removes somebody from a company takes its places and then
// their keys, so the other order would have the two wait for each other. The key is locked for change, as it is written
// when it was used.
func (s *Service) hold(ctx context.Context, what attempt, a *accepted) (refusal.Reason, error) {
	projectID := identity.ProjectOf(ctx).ID
	who, err := s.holdIdentity(ctx, projectID, a.claims.Subject, what.alone)
	if err != nil {
		return "", fmt.Errorf("locking the non-human identity that signed an assertion: %w", err)
	}
	if who != nil {
		a.who = *who
		if a.tenantID, err = what.tenant(ctx, a.claims, a.who); err != nil {
			return "", err
		}
	}
	if a.tenantID != "" {
		humanID := a.who.OwnerUserID
		if a.who.OwnerTenantID != "" {
			humanID = a.key.FirstAddedBy
		}
		if a.entrance, err = s.at(ctx, a.tenantID, a.who, humanID); err != nil {
			return "", err
		}
	}
	key, err := s.d.Keys.Lock(ctx, projectID, a.claims.KeyID, false)
	if err != nil {
		return "", fmt.Errorf("locking the key that signed an assertion: %w", err)
	}
	if key != nil {
		a.key = *key
	}
	a.atMs = s.now() // After the locks: what waited for a suspension is not dated before it.
	return stillHolds(who, key, a.claims, identity.CallerOf(ctx).Network, a.atMs), nil
}

// holdIdentity locks an identity, for change where alone and shared with others otherwise, and returns it or nil.
func (s *Service) holdIdentity(ctx context.Context, projectID, id string, alone bool) (*store.NonHumanAccount, error) {
	if !alone {
		return s.d.Accounts.LockShared(ctx, projectID, id)
	}
	held, err := s.d.Accounts.Lock(ctx, projectID, []string{id})
	if err != nil {
		return nil, err
	}
	return among(held, id), nil
}

// verified reads an assertion and checks its signature with the key it names. Nothing it says is believed before that,
// but which key to look for. It returns the key as soon as it is the subject's, so that a refusal can say whose it was.
//
// The key is looked for in the project of the context, so an identity of one project is nobody in another. The
// algorithm is the stored key's, never the one the assertion names.
func (s *Service) verified(ctx context.Context, compact, typ string) (*jwt.NonHumanIdentityAssertion, identity.NonHumanKey, refusal.Reason, error) {
	unproved, err := jwt.ReadNonHumanIdentityAssertion(compact)
	if err != nil {
		return nil, identity.NonHumanKey{}, refusal.Malformed, nil //nolint:nilerr // The reason says it: nobody is told more.
	}
	if strings.Contains(unproved.KeyID+unproved.Subject+unproved.Tenant+unproved.SessionID, "\x00") {
		return nil, identity.NonHumanKey{}, refusal.Malformed, nil // No id has a zero byte, and the database takes none.
	}
	project := identity.ProjectOf(ctx).ID
	key, err := s.d.Keys.Get(ctx, project, unproved.KeyID)
	if err != nil {
		return nil, identity.NonHumanKey{}, "", fmt.Errorf("reading the key an assertion names: %w", err)
	}
	if key == nil || key.IdentityID != unproved.Subject {
		return nil, identity.NonHumanKey{}, refusal.KeyUnknown, nil
	}
	audience := jwt.NonHumanIdentityAudience(s.d.Issuer, project)
	claims, err := jwt.VerifyNonHumanIdentityAssertion(compact, typ, audience, key.PublicKey, keyAlgorithms[key.Algorithm])
	if err != nil {
		return nil, *key, refusal.AssertionInvalid, nil //nolint:nilerr // The reason says it: nobody is told more.
	}
	return claims, *key, "", nil
}

// stillHolds says why an assertion that was signed right does not count now, or "".
//
// The times of an assertion are compared in whole seconds, as it has them: one far in the future, in milliseconds,
// would be no number any more.
func stillHolds(who *store.NonHumanAccount, key *identity.NonHumanKey, claims *jwt.NonHumanIdentityAssertion, network string, nowMs int64) refusal.Reason {
	const second = int64(time.Second / time.Millisecond)
	if who == nil || who.Kind != identity.UserKindNonHuman {
		return refusal.KeyUnknown
	}
	if key == nil || !worksAt(*key, nowMs) {
		return refusal.KeyStopped
	}
	if (nowMs+assertionLeadMs)/second < max(claims.IssuedAt, claims.NotBefore) || nowMs/second >= claims.ExpiresAt {
		return refusal.OutsideWindow
	}
	if !identity.IsActiveStatus(who.Status) {
		return refusal.IdentityInactive
	}
	// Networks nobody can read take nobody: the identity was kept to some.
	networks, err := networksOf(who.AllowedNetworks)
	if err != nil || !door.NetworkTaken(networks, network) {
		return refusal.NetworkNotAllowed
	}
	return ""
}

// turnedAway writes the audit line of an assertion that was refused, by and about the identity where one is known. The
// line has the reason and no part of the assertion.
func (s *Service) turnedAway(ctx context.Context, step audit.EventType, identityID, tenantID string, reason refusal.Reason) error {
	details, err := json.Marshal(map[string]string{"reason": string(reason), "operation": string(step)})
	if err != nil {
		return fmt.Errorf("writing the details of a refused assertion: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		ProjectID: identity.ProjectOf(ctx).ID,
		TenantID:  tenantID,
		EventType: string(audit.EventNonHumanIdentitySignInRefused),
		Actor:     identityID,
		Target:    identityID,
		Details:   details,
	})
	if err != nil {
		return fmt.Errorf("writing the audit line of a refused assertion: %w", err)
	}
	return nil
}

// did writes the audit line of what an identity did itself with an assertion, in the transaction of it. What it did in
// a company is in that company's list.
func (s *Service) did(ctx context.Context, step audit.EventType, a accepted, details map[string]any) error {
	line, err := audited(string(step), identity.ProjectOf(ctx).ID, a.who, details)
	if err != nil {
		return err
	}
	line.Actor, line.TenantID = a.who.ID, a.tenantID
	if err := s.d.Events.Audit(ctx, line); err != nil {
		return fmt.Errorf("writing the audit line %s: %w", step, err)
	}
	return nil
}

// answer is what a program is told for a reason. Everything that would help somebody who holds a stolen or a guessed
// key is one and the same answer, and the reason is in the log and the audit list only. The others come only after the
// signature held.
func answer(reason refusal.Reason) *identity.Refusal {
	switch reason {
	case refusal.RateLimited:
		return identity.Refuse(connect.CodeResourceExhausted, reason, "too many attempts for this non-human identity")
	case refusal.SelfRotationOff:
		return identity.Refuse(connect.CodeFailedPrecondition, reason,
			"self_rotation_off: the project does not let an identity rotate its own keys")
	case refusal.RotatedRecently:
		return identity.Refuse(connect.CodeFailedPrecondition, reason,
			"rotated_recently: the identity rotated a key less than a day ago")
	case refusal.KeyLimit:
		return identity.Refuse(connect.CodeFailedPrecondition, reason, "the non-human identity already has two keys that work")
	case refusal.KeyExists:
		return identity.Refuse(connect.CodeAlreadyExists, reason, "the project already holds that public key")
	case refusal.NewKeyInvalid:
		return identity.Refuse(connect.CodeInvalidArgument, reason,
			"new_key must have a name, ES256 or EdDSA, and a public key of that algorithm")
	default:
		return identity.Refuse(connect.CodeUnauthenticated, reason, "non-human identity assertion refused")
	}
}
