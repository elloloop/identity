package nonhuman

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/jwt"
)

// keyAlgorithms are the algorithms a key may have, by the word its row keeps, each with its name in a signed token.
var keyAlgorithms = map[string]string{
	"es256": jwt.NonHumanIdentityAlgES256,
	"eddsa": jwt.NonHumanIdentityAlgEdDSA,
}

// maxWhichRunes is how much of the names of an identity and its key a message shows.
const maxWhichRunes = 80

// NewKey is a public key to add to an identity. PublicKey is its DER form (SubjectPublicKeyInfo). ExpiresAtMs is 0 for
// the longest the project lets a key last.
type NewKey struct {
	IdentityID  string
	Name        string
	Algorithm   string
	PublicKey   []byte
	ExpiresAtMs int64
}

// AddKey adds a public key an identity signs in with. For a company's own, the key works for as long as whoever adds
// it is an admin there with that duty.
//
// The caller's row is locked beside the identity's, so that their leaving a company never crosses with the key:
// whichever is first, the key ends up revoked or refused.
func (s *Service) AddKey(ctx context.Context, surface Surface, n NewKey) (identity.NonHumanKey, error) {
	name, err := readKey(n.Name, n.Algorithm, n.PublicKey)
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	n.Name = name
	var people []string
	if surface == SurfaceOwn { // Everybody else's account is in another project, or is none.
		people = []string{identity.CallerOf(ctx).UserID}
	}
	var added identity.NonHumanKey
	err = s.changing(ctx, surface, ActionAddKey, n.IdentityID, people, func(ctx context.Context, c change) error {
		var err error
		added, err = s.add(ctx, c, n)
		return err
	})
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	return added, nil
}

// add adds a key to the identity of a change, in its transaction. A key the identity has already and that works is
// given back as it is: that is the same request sent again.
func (s *Service) add(ctx context.Context, c change, n NewKey) (identity.NonHumanKey, error) {
	if err := mayEnrol(c.policy, c.surface, c.caller, c.atMs); err != nil {
		return identity.NonHumanKey{}, err
	}
	if !identity.IsActiveStatus(c.who.Status) {
		return identity.NonHumanKey{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanNotActive,
			"the non-human identity is not active")
	}
	held, retired, err := s.d.Keys.ByPublicKey(ctx, identity.ProjectOf(ctx).ID, n.PublicKey)
	if err != nil {
		return identity.NonHumanKey{}, fmt.Errorf("looking for the public key of a non-human identity: %w", err)
	}
	if held != nil && held.IdentityID == c.who.ID && worksAt(*held, c.atMs) {
		return *held, nil
	}
	if held != nil || retired {
		return identity.NonHumanKey{}, publicKeyTaken()
	}
	longestMs, err := s.longestFor(ctx, c)
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	endsMs, err := keyEnds(n.ExpiresAtMs, c.atMs, longestMs)
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	key, err := s.place(ctx, identity.NonHumanKey{
		IdentityID:     c.who.ID,
		Name:           n.Name,
		Algorithm:      n.Algorithm,
		PublicKey:      n.PublicKey,
		CreatedBy:      c.caller.By(),
		FirstAddedBy:   c.caller.By(),
		FirstAddedAtMs: c.atMs,
		CreatedAtMs:    c.atMs,
		ExpiresAtMs:    endsMs,
	})
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	details := map[string]any{
		"key_id": key.ID, "algorithm": key.Algorithm, "fingerprint": Fingerprint(key.PublicKey), "expires_at_ms": key.ExpiresAtMs,
	}
	if err := s.keepLine(ctx, audit.EventNonHumanIdentityKeyAdded, c.who, details); err != nil {
		return identity.NonHumanKey{}, err
	}
	if c.by == identity.NonHumanIdentityAuthorityOwner {
		return key, nil
	}
	return key, s.told(ctx, c.who, key)
}

// longestFor says how long a key the caller adds now may last. A company's own takes a key only from somebody who runs
// its identities at this moment, as the key works no longer than they do.
func (s *Service) longestFor(ctx context.Context, c change) (int64, error) {
	if c.who.OwnerTenantID == "" {
		return longestKey(c.policy, identity.ProjectWays{}, identity.NonHumanRule{}, false), nil
	}
	at, err := s.at(ctx, c.who.OwnerTenantID, c.who, c.caller.UserID)
	if err != nil {
		return 0, err
	}
	if !standsForKeys(at.standing, c.atMs) {
		return 0, identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanAdderOut,
			"only somebody who manages the organisation's non-human identities may add a key to one of them")
	}
	return longestKey(c.policy, at.project, at.rule, true), nil
}

// publicKeyTaken refuses a public key the project holds already or never takes again. It says nothing of whose it is.
func publicKeyTaken() *identity.Refusal {
	return identity.Refuse(connect.CodeAlreadyExists, refusal.KeyExists, "the project already holds that public key")
}

// Keys returns an identity's keys, newest first, those that stopped too. Each says who first added it, so that an admin
// sees which keys of a company's own go when somebody leaves. A line is written of every list but the owner's own.
func (s *Service) Keys(ctx context.Context, surface Surface, id string) ([]identity.NonHumanKey, error) {
	who, _, err := s.seen(ctx, surface, id)
	if err != nil {
		return nil, err
	}
	keys, err := s.d.Keys.Of(ctx, identity.ProjectOf(ctx).ID, who.ID)
	if err != nil {
		return nil, fmt.Errorf("reading the keys of a non-human identity: %w", err)
	}
	atMs := s.now()
	for i := range keys {
		keys[i] = asOf(keys[i], atMs)
	}
	if authority(surface, identity.CallerOf(ctx), who) != identity.NonHumanIdentityAuthorityOwner {
		if err := s.keepLine(ctx, audit.EventNonHumanIdentityKeysListed, who, nil); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// RevokeKey stops a key now and for ever, and ends the sessions it opened. Its public key is never taken again.
func (s *Service) RevokeKey(ctx context.Context, surface Surface, id, keyID, reason string) (identity.NonHumanKey, error) {
	switch reason {
	case "":
		reason = RevokedByHand
	case RevokedByHand, RevokedCompromised:
	default:
		return identity.NonHumanKey{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"reason must be revoked or compromised")
	}
	var revoked identity.NonHumanKey
	err := s.changing(ctx, surface, ActionRevokeKey, id, nil, func(ctx context.Context, c change) error {
		var err error
		revoked, err = s.revoke(ctx, c, strings.TrimSpace(keyID), reason)
		return err
	})
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	return revoked, nil
}

// revoke stops one key of the identity of a change, in its transaction. A key that had stopped before keeps its time
// and its reason, and loses the sessions it still had.
func (s *Service) revoke(ctx context.Context, c change, keyID, reason string) (identity.NonHumanKey, error) {
	projectID := identity.ProjectOf(ctx).ID
	key, err := s.d.Keys.Lock(ctx, projectID, keyID, false)
	if err != nil {
		return identity.NonHumanKey{}, fmt.Errorf("locking a key of a non-human identity: %w", err)
	}
	if key == nil || key.IdentityID != c.who.ID {
		return identity.NonHumanKey{}, identity.Refuse(connect.CodeNotFound, refusal.KeyUnknown, "the identity has no such key")
	}
	stoppedNow, err := s.d.Keys.Revoke(ctx, projectID, c.who.ID, key.ID, reason, c.atMs)
	if err != nil {
		return identity.NonHumanKey{}, fmt.Errorf("revoking a key of a non-human identity: %w", err)
	}
	sessions, err := s.ended(ctx, store.NonHumanSessionsOf{KeyIDs: []string{key.ID}}, endKeyStopped, c.atMs)
	if err != nil {
		return identity.NonHumanKey{}, err
	}
	if stoppedNow {
		key.RevokedAtMs, key.RevocationReason = c.atMs, reason
	}
	answersFor := c.who.OwnerUserID
	if c.who.OwnerTenantID != "" {
		answersFor = key.FirstAddedBy
	}
	if stoppedNow && answersFor != "" {
		return *key, s.stopped(ctx, c.who.OwnerTenantID, answersFor, eventKeyRevoked,
			string(audit.EventNonHumanIdentityKeyRevoked), []identity.NonHumanKey{*key})
	}
	// Nothing changed, or nobody answers for the identity: an event has nobody to be about, and only the line is left.
	details := map[string]any{"key_id": key.ID, "reason": reason, "unchanged": !stoppedNow, "sessions_ended": sessions}
	return asOf(*key, c.atMs), s.keepLine(ctx, audit.EventNonHumanIdentityKeyRevoked, c.who, details)
}

// place writes a key once there is room for it, for an added and for a rotated one, and returns it with its id. Room is
// counted at the moment the key is added at. The caller holds the identity's row.
//
// The table refuses a public key that another identity got a moment ago.
func (s *Service) place(ctx context.Context, key identity.NonHumanKey) (identity.NonHumanKey, error) {
	key.ProjectID, key.ID = identity.ProjectOf(ctx).ID, identity.NewID()
	working, err := s.d.Keys.CountWorking(ctx, key.ProjectID, key.IdentityID, key.CreatedAtMs)
	if err != nil {
		return identity.NonHumanKey{}, fmt.Errorf("counting the keys of a non-human identity: %w", err)
	}
	if working >= maxWorkingKeys {
		return identity.NonHumanKey{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.KeyLimit,
			"the non-human identity already has two keys that work")
	}
	added, err := s.d.Keys.Insert(ctx, key)
	if err != nil {
		return identity.NonHumanKey{}, fmt.Errorf("adding a key to a non-human identity: %w", err)
	}
	if !added {
		return identity.NonHumanKey{}, publicKeyTaken()
	}
	return key, nil
}

// told tells whoever answers for an identity that a key of it was added or rotated: its owner, or its company's owners
// and admins. A stopped or revoked key is told by its event. The key is told of once, as the message goes by its id.
func (s *Service) told(ctx context.Context, who store.NonHumanAccount, key identity.NonHumanKey) error {
	if who.OwnerUserID == "" && who.OwnerTenantID == "" {
		return nil
	}
	which := []rune(who.Name + ": " + key.Name)
	about := identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID,
		EventID:   key.ID,
		UserID:    who.OwnerUserID,
		TenantID:  who.OwnerTenantID,
		Fields:    map[string]string{"what": keyAdded, "which": string(which[:min(len(which), maxWhichRunes)])},
	}
	if err := s.d.Teller.Tell(ctx, keyChanged, about); err != nil {
		return fmt.Errorf("telling of a new key of a non-human identity: %w", err)
	}
	return nil
}

// mayEnrol refuses to add a key to whoever did not sign in lately and with two steps. A key signs in for months, so it
// takes more to add one than to use a session.
//
// An operator is asked only for the first, as they are held to two steps before they come this far. One that is no
// person, the server's own secret or a program, has nothing to do again, and passes.
func mayEnrol(p Policy, surface Surface, caller identity.Caller, nowMs int64) error {
	noHuman := caller.UserID == "" || caller.Claims.Kind == identity.ClaimNonHuman
	if surface == SurfaceOperator && noHuman {
		return nil
	}
	withinMs := p.EnrolWithinMs
	if surface == SurfaceProject {
		withinMs = min(withinMs, p.ConsoleEnrolWithinMs)
	}
	signedInMs := caller.Claims.AuthTime * int64(time.Second/time.Millisecond)
	if signedInMs == 0 || nowMs-signedInMs > withinMs {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanEnrolAgain, "sign in again to add a key")
	}
	if surface != SurfaceOperator && !slices.Contains(caller.Claims.AMR, "mfa") {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanEnrolTwoSteps,
			"second_factor_required: sign in with a second factor to add a key")
	}
	return nil
}

// readKey checks a key somebody wants to add, and returns its name without the spaces around it. A refusal says what is
// wrong and never repeats the key.
func readKey(name, algorithm string, publicKey []byte) (cleanName string, err error) {
	invalid := func(what string) error {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NewKeyInvalid, what)
	}
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxKeyNameRunes || strings.ContainsFunc(name, unicode.IsControl) {
		return "", invalid("name must be 1 to " + strconv.Itoa(maxKeyNameRunes) + " characters without controls")
	}
	signs, ok := keyAlgorithms[algorithm]
	if !ok {
		return "", invalid("algorithm must be ES256 or EdDSA")
	}
	if _, err := jwt.ParseNonHumanIdentityPublicKey(publicKey, signs); err != nil {
		return "", invalid("public_key is not a DER SubjectPublicKeyInfo of its algorithm in canonical form")
	}
	return name, nil
}

// longestKey says how long a key added now may last at most. For a company's own it is the shortest of what the project
// says of every key, what it says of a company's, and the company's rule: past that it would open nothing anyway.
//
// A person's identity is not held to a company's rule here: it may work in several, and each asks at its own door.
func longestKey(p Policy, project identity.ProjectWays, rule identity.NonHumanRule, companysOwn bool) int64 {
	if !companysOwn {
		return p.KeyLongestMs
	}
	if oldestMs := door.OldestKeyMs(project, rule, true); oldestMs > 0 {
		return min(p.KeyLongestMs, oldestMs)
	}
	return p.KeyLongestMs
}

// keyEnds returns when a new key ends: when it was asked to, or at the latest it may where nothing was asked.
func keyEnds(askedMs, nowMs, longestMs int64) (int64, error) {
	if askedMs == 0 {
		return nowMs + longestMs, nil
	}
	if askedMs < nowMs+minKeyLastsMs || askedMs > nowMs+longestMs {
		return 0, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"expires_at must be between an hour and "+lasting(longestMs)+" ahead")
	}
	return askedMs, nil
}

// lasting says a length of time in the largest unit it is whole in: "90 days", "36 hours", or "1h30m0s" where it is
// neither.
func lasting(ms int64) string {
	const hourMs = int64(time.Hour / time.Millisecond)
	switch hours := ms / hourMs; {
	case ms%hourMs != 0 || hours < 2:
		return (time.Duration(ms) * time.Millisecond).String()
	case hours%24 != 0 || hours < 48:
		return strconv.FormatInt(hours, 10) + " hours"
	default:
		return strconv.FormatInt(hours/24, 10) + " days"
	}
}

// stopsAt returns when a key stopped, or will.
func stopsAt(k identity.NonHumanKey) int64 {
	if k.RevokedAtMs != 0 {
		return k.RevokedAtMs
	}
	return k.ExpiresAtMs
}

// worksAt says whether a key signs in at a moment.
func worksAt(k identity.NonHumanKey, atMs int64) bool { return atMs < stopsAt(k) }

// asOf returns a key as it reads at a moment: one that ran out reads as stopped then, because it expired.
func asOf(k identity.NonHumanKey, atMs int64) identity.NonHumanKey {
	if k.RevokedAtMs == 0 && k.ExpiresAtMs <= atMs {
		k.RevokedAtMs, k.RevocationReason = k.ExpiresAtMs, KeyExpired
	}
	return k
}

// Fingerprint returns the short form of a public key that people compare: its SHA-256 in lower-case hex.
func Fingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])
}
