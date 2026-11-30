package memory

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// nonHumanIdentityAssertion is the key of one used assertion id: the
// identity that used it and the id, as the store's primary key has it.
type nonHumanIdentityAssertion struct {
	identityID string
	jti        string
}

// nowMs is the store's clock in milliseconds: the one every project of the
// store shares, and the only clock service.NonHumanIdentityRepository reads.
func (r *Repo) nowMs() int64 { return r.registry.now().UnixMilli() }

// accountLocked is the account id names in this project, or nil.
func (r *Repo) accountLocked(id string) *service.User { return r.users[id] }

// keyOfIdentityLocked is the key id names when it is identityID's, else nil.
func (r *Repo) keyOfIdentityLocked(identityID, keyID string) *service.NonHumanIdentityKey {
	key := r.nonHumanIdentityKeys[keyID]
	if key == nil || key.IdentityID != identityID {
		return nil
	}
	return key
}

// workingKeysLocked counts the identity's keys that work at nowMs.
func (r *Repo) workingKeysLocked(identityID string, nowMs int64) int {
	n := 0
	for _, key := range r.nonHumanIdentityKeys {
		if key.IdentityID == identityID && key.WorksAt(nowMs) {
			n++
		}
	}
	return n
}

// publicKeyHeldLocked reports whether the project holds publicKey for any
// identity, whether the key still works or not, or retired it when it revoked
// the key it was in (retireKeyLocked), which outlives the key.
func (r *Repo) publicKeyHeldLocked(publicKey []byte) bool {
	if _, retired := r.nonHumanIdentityRetiredKeys[string(publicKey)]; retired {
		return true
	}
	for _, key := range r.nonHumanIdentityKeys {
		if bytes.Equal(key.PublicKey, publicKey) {
			return true
		}
	}
	return false
}

// retireKeyLocked records key's public key as retired, which a revocation does
// in the same step as it stops the key.
func (r *Repo) retireKeyLocked(key *service.NonHumanIdentityKey) {
	r.nonHumanIdentityRetiredKeys[string(key.PublicKey)] = struct{}{}
}

// stateLocked is the identity's state, created when it has none.
func (r *Repo) stateLocked(identityID string) *service.NonHumanIdentityState {
	state := r.nonHumanIdentityStates[identityID]
	if state == nil {
		state = &service.NonHumanIdentityState{IdentityID: identityID}
		r.nonHumanIdentityStates[identityID] = state
	}
	return state
}

// ownerChangedLocked is what every write that changes an identity's
// OwnerUserID does in the same step: it gives the identity an owner again,
// revokes the keys of the identity that work for
// service.NonHumanIdentityKeyOwnerChanged and ends its sessions. It returns
// the ids of the keys it revoked, ascending.
func (r *Repo) ownerChangedLocked(identityID string) []string {
	if state := r.nonHumanIdentityStates[identityID]; state != nil {
		state.UnownedSinceMs = 0
	}
	nowMs := r.nowMs()
	revoked := make([]string, 0)
	for id, key := range r.nonHumanIdentityKeys {
		if key.IdentityID == identityID && key.WorksAt(nowMs) {
			key.RevokedAtMs, key.RevocationReason = nowMs, service.NonHumanIdentityKeyOwnerChanged
			r.retireKeyLocked(key)
			revoked = append(revoked, id)
		}
	}
	slices.Sort(revoked)
	r.revokeNonHumanIdentitySessionsLocked(nowMs, func(s *service.NonHumanIdentitySession) bool { return s.IdentityID == identityID })
	return revoked
}

// markReactivatedLocked is what every write that sets a non-human identity's
// status back to active does in the same step: it starts the dormancy clock
// again, as a sign-in does.
func (r *Repo) markReactivatedLocked(before *service.User, after *service.User) {
	if after != nil && after.IsActiveNonHumanIdentity() && !before.IsActiveNonHumanIdentity() {
		state := r.stateLocked(after.ID)
		state.LastActiveAtMs, state.SuspendedBy = r.nowMs(), service.NonHumanIdentityAuthorityNone
	}
}

// markOrphansLocked is what deleting the human account userID does in the same
// step: each identity it owned stays as it is, still naming it, and is
// unowned from now.
func (r *Repo) markOrphansLocked(userID string) {
	owner := r.users[userID]
	if owner == nil || owner.IsNonHumanIdentity() {
		return
	}
	nowMs := r.nowMs()
	for _, u := range r.users {
		if u.IsNonHumanIdentity() && u.OwnerUserID == userID {
			r.stateLocked(u.ID).UnownedSinceMs = nowMs
		}
	}
}

// deleteNonHumanIdentityLocked drops everything the store keeps about the
// identity whose account is being deleted.
func (r *Repo) deleteNonHumanIdentityLocked(identityID string) {
	for id, key := range r.nonHumanIdentityKeys {
		if key.IdentityID == identityID {
			delete(r.nonHumanIdentityKeys, id)
		}
	}
	for use := range r.nonHumanIdentityAssertions {
		if use.identityID == identityID {
			delete(r.nonHumanIdentityAssertions, use)
		}
	}
	for sid, session := range r.nonHumanIdentitySessions {
		if session.IdentityID == identityID {
			delete(r.nonHumanIdentitySessions, sid)
		}
	}
	delete(r.nonHumanIdentityStates, identityID)
}

func invalidNonHumanIdentityArgument(what string) error {
	return fmt.Errorf("memory: %s: %w", what, service.ErrInvalidArgument)
}

func notAnAccount(op, identityID string) error {
	return fmt.Errorf("memory: %s: identity %q is not an account of the project: %w", op, identityID, service.ErrNotFound)
}

// ── Keys ──────────────────────────────────────────────────────────

func (r *Repo) AddNonHumanIdentityKey(_ context.Context, key *service.NonHumanIdentityKey, ownerUserID string, lifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	const op = "AddNonHumanIdentityKey"
	if err := key.CheckNew(lifetime); err != nil {
		return nil, fmt.Errorf("memory: %s: %w", op, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	account := r.accountLocked(key.IdentityID)
	if account == nil {
		return nil, notAnAccount(op, key.IdentityID)
	}
	if account.OwnerUserID != ownerUserID {
		return nil, service.ErrNonHumanIdentityOwnerChanged
	}
	nowMs := r.nowMs()
	if r.workingKeysLocked(key.IdentityID, nowMs) >= service.MaxActiveNonHumanIdentityKeys {
		return nil, service.ErrNonHumanIdentityKeyLimit
	}
	return r.insertKeyLocked(op, key, lifetime, nowMs)
}

// insertKeyLocked stores key created at nowMs, once the caller has counted
// the identity's keys.
func (r *Repo) insertKeyLocked(op string, key *service.NonHumanIdentityKey, lifetime time.Duration, nowMs int64) (*service.NonHumanIdentityKey, error) {
	if _, taken := r.nonHumanIdentityKeys[key.ID]; taken || r.publicKeyHeldLocked(key.PublicKey) {
		return nil, fmt.Errorf("memory: %s: key %q: %w", op, key.ID, service.ErrAlreadyExists)
	}
	stored := *key
	stored.PublicKey = bytes.Clone(key.PublicKey)
	stored.CreatedAtMs, stored.ExpiresAtMs = nowMs, nowMs+lifetime.Milliseconds()
	stored.LastUsedAtMs, stored.RevokedAtMs, stored.RevocationReason = 0, 0, ""
	r.nonHumanIdentityKeys[stored.ID] = &stored
	return stored.AsOf(nowMs), nil
}

func (r *Repo) GetNonHumanIdentityKey(_ context.Context, keyID string) (*service.NonHumanIdentityKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := r.nonHumanIdentityKeys[keyID]
	if key == nil {
		return nil, nil
	}
	return key.AsOf(r.nowMs()), nil
}

func (r *Repo) ListNonHumanIdentityKeys(_ context.Context, identityID string) ([]*service.NonHumanIdentityKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	keys := make([]*service.NonHumanIdentityKey, 0)
	for _, key := range r.nonHumanIdentityKeys {
		if key.IdentityID == identityID {
			keys = append(keys, key.AsOf(nowMs))
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].CreatedAtMs != keys[j].CreatedAtMs {
			return keys[i].CreatedAtMs > keys[j].CreatedAtMs
		}
		return keys[i].ID > keys[j].ID
	})
	return keys, nil
}

func (r *Repo) RevokeNonHumanIdentityKey(_ context.Context, identityID, keyID, reason string) (service.NonHumanIdentityKeyRevocation, error) {
	const op = "RevokeNonHumanIdentityKey"
	if reason == "" {
		return service.NonHumanIdentityKeyRevocation{}, invalidNonHumanIdentityArgument(op)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := r.keyOfIdentityLocked(identityID, keyID)
	if key == nil {
		return service.NonHumanIdentityKeyRevocation{}, fmt.Errorf("memory: %s: %w", op, service.ErrNotFound)
	}
	nowMs := r.nowMs()
	changed := key.WorksAt(nowMs)
	if changed {
		key.RevokedAtMs, key.RevocationReason = nowMs, reason
	}
	// Retired whether or not this call revoked it, as the sessions below end
	// whether or not it did.
	if key.RevokedAtMs != 0 {
		r.retireKeyLocked(key)
	}
	ended := r.revokeNonHumanIdentitySessionsLocked(nowMs, func(s *service.NonHumanIdentitySession) bool { return s.KeyID == keyID })
	return service.NonHumanIdentityKeyRevocation{Key: key.AsOf(nowMs), Changed: changed, EndedSessions: ended}, nil
}

// revokeNonHumanIdentitySessionsLocked revokes, at nowMs, the SessionRecord
// of every session of this project that which holds for and that is not
// revoked yet, and returns their sids ascending.
func (r *Repo) revokeNonHumanIdentitySessionsLocked(nowMs int64, which func(*service.NonHumanIdentitySession) bool) []string {
	sids := make([]string, 0)
	for sid, session := range r.nonHumanIdentitySessions {
		if !which(session) {
			continue
		}
		if record := r.sessionRecordLocked(sid); record != nil && record.RevokedAtMs == 0 {
			r.revokeSessionLocked(sid, nowMs)
			sids = append(sids, sid)
		}
	}
	slices.Sort(sids)
	return sids
}

// sessionRecordLocked is the SessionRecord of sid, or nil.
func (r *Repo) sessionRecordLocked(sid string) *service.SessionRecord {
	for _, record := range r.sessions {
		if record.SID == sid {
			return record
		}
	}
	return nil
}

// ── Assertions ────────────────────────────────────────────────────

// judgeAssertionLocked is the first refusal that holds for use at nowMs, in
// the order the constants are declared, or acceptance.
func (r *Repo) judgeAssertionLocked(use service.NonHumanIdentityAssertionUse, nowMs int64) service.NonHumanIdentityRefusal {
	key := r.keyOfIdentityLocked(use.IdentityID, use.KeyID)
	switch {
	case key == nil:
		return service.NonHumanIdentityRefusedKeyUnknown
	case !key.WorksAt(nowMs):
		return service.NonHumanIdentityRefusedKeyStopped
	case !r.accountLocked(use.IdentityID).IsActiveNonHumanIdentity():
		return service.NonHumanIdentityRefusedIdentityInactive
	case !use.Within(nowMs):
		return service.NonHumanIdentityRefusedOutsideWindow
	}
	if _, used := r.nonHumanIdentityAssertions[nonHumanIdentityAssertion{use.IdentityID, use.JWTID}]; used {
		return service.NonHumanIdentityRefusedReplayed
	}
	return service.NonHumanIdentityAccepted
}

// recordUseLocked records an accepted use: the one-time id, the key's last
// use and the identity's last activity.
func (r *Repo) recordUseLocked(use service.NonHumanIdentityAssertionUse, nowMs int64) {
	r.nonHumanIdentityAssertions[nonHumanIdentityAssertion{use.IdentityID, use.JWTID}] = use.ExpiresAtMs
	r.nonHumanIdentityKeys[use.KeyID].LastUsedAtMs = max(r.nonHumanIdentityKeys[use.KeyID].LastUsedAtMs, nowMs)
	state := r.stateLocked(use.IdentityID)
	state.LastActiveAtMs = max(state.LastActiveAtMs, nowMs)
}

func (r *Repo) UseNonHumanIdentityAssertion(_ context.Context, use service.NonHumanIdentityAssertionUse) (service.NonHumanIdentityRefusal, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	if refusal := r.judgeAssertionLocked(use, nowMs); refusal != service.NonHumanIdentityAccepted {
		return refusal, nil
	}
	r.recordUseLocked(use, nowMs)
	return service.NonHumanIdentityAccepted, nil
}

func (r *Repo) RotateNonHumanIdentityKey(_ context.Context, rotation service.NonHumanIdentityKeyRotation) (*service.NonHumanIdentityKeyRotated, service.NonHumanIdentityRefusal, error) {
	const op = "RotateNonHumanIdentityKey"
	use, next := rotation.Use, rotation.Next
	if err := rotation.Check(); err != nil {
		return nil, "", fmt.Errorf("memory: %s: %w", op, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	if refusal := r.judgeAssertionLocked(use, nowMs); refusal != service.NonHumanIdentityAccepted {
		return nil, refusal, nil
	}
	if last := r.nonHumanIdentityStates[use.IdentityID]; last != nil && last.LastRotatedAtMs != 0 &&
		nowMs-last.LastRotatedAtMs < service.NonHumanIdentityRotationInterval.Milliseconds() {
		return nil, service.NonHumanIdentityRefusedRotatedRecently, nil
	}
	if r.workingKeysLocked(use.IdentityID, nowMs) >= service.MaxActiveNonHumanIdentityKeys {
		return nil, service.NonHumanIdentityRefusedKeyLimit, nil
	}
	if r.publicKeyHeldLocked(next.PublicKey) {
		return nil, service.NonHumanIdentityRefusedKeyExists, nil
	}
	if !rotation.Admitted() {
		return nil, service.NonHumanIdentityRefusedRateLimited, nil
	}
	stored, err := r.insertKeyLocked(op, next, rotation.Lifetime, nowMs)
	if err != nil {
		return nil, "", err
	}
	signing := r.nonHumanIdentityKeys[use.KeyID]
	signing.ExpiresAtMs = min(signing.ExpiresAtMs, nowMs+rotation.Overlap.Milliseconds())
	r.recordUseLocked(use, nowMs)
	r.stateLocked(use.IdentityID).LastRotatedAtMs = nowMs
	return &service.NonHumanIdentityKeyRotated{Next: stored, Previous: signing.AsOf(nowMs)}, service.NonHumanIdentityAccepted, nil
}

// ── Sessions ──────────────────────────────────────────────────────

// withExpiries is a copy of session with its computed expiries set.
func withExpiries(session *service.NonHumanIdentitySession, nowMs int64) (*service.NonHumanIdentitySession, bool) {
	read := *session
	within := read.Within(nowMs)
	return &read, within
}

func (r *Repo) CreateNonHumanIdentitySession(_ context.Context, session *service.NonHumanIdentitySession, limits service.NonHumanIdentitySessionLimits) (*service.NonHumanIdentitySession, error) {
	const op = "CreateNonHumanIdentitySession"
	if err := session.CheckNew(limits); err != nil {
		return nil, fmt.Errorf("memory: %s: %w", op, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	identity := r.accountLocked(session.IdentityID)
	if identity == nil {
		return nil, notAnAccount(op, session.IdentityID)
	}
	if !identity.IsActiveNonHumanIdentity() {
		return nil, fmt.Errorf("memory: %s: %w", op, service.ErrNonHumanIdentityNotActive)
	}
	// R2 ends a key's sessions by key id, so a session recorded under a key
	// that is not its identity's would outlive the revocation of the key that
	// signed it in.
	// A key revoked or expired since the assertion's use opens nothing: the
	// revocation ended the key's sessions before this one existed.
	nowMs := r.nowMs()
	switch key := r.nonHumanIdentityKeys[session.KeyID]; {
	case key == nil:
		return nil, fmt.Errorf("memory: %s: key %q is not a key of this project: %w", op, session.KeyID, service.ErrNotFound)
	case key.IdentityID != session.IdentityID:
		return nil, fmt.Errorf("memory: %s: key %q is not a key of identity %q: %w", op, session.KeyID, session.IdentityID, service.ErrInvalidArgument)
	case !key.WorksAt(nowMs):
		return nil, fmt.Errorf("memory: %s: key %q: %w", op, session.KeyID, service.ErrNonHumanIdentityKeyNotLive)
	}
	if _, taken := r.nonHumanIdentitySessions[session.SID]; taken || r.sessionRecordLocked(session.SID) != nil {
		return nil, fmt.Errorf("memory: %s: sid %q: %w", op, session.SID, service.ErrAlreadyExists)
	}
	stored := *session
	stored.CreatedAtMs, stored.RenewedAtMs = nowMs, nowMs
	stored.IdleTimeoutMs, stored.ExpiresAtMs = limits.Idle.Milliseconds(), 0
	if limits.Absolute > 0 {
		stored.ExpiresAtMs = nowMs + limits.Absolute.Milliseconds()
	}
	r.nonHumanIdentitySessions[stored.SID] = &stored
	recordID := r.nextID()
	r.sessions[recordID] = &service.SessionRecord{NodeID: recordID, SID: stored.SID, UserID: stored.IdentityID, CreatedAtMs: nowMs}
	read, _ := withExpiries(&stored, nowMs)
	return read, nil
}

// liveSessionLocked is the identity's session sid when its SessionRecord is
// neither gone nor revoked, else nil.
func (r *Repo) liveSessionLocked(identityID, sid string) *service.NonHumanIdentitySession {
	session := r.nonHumanIdentitySessions[sid]
	if session == nil || session.IdentityID != identityID {
		return nil
	}
	if record := r.sessionRecordLocked(sid); record == nil || record.RevokedAtMs != 0 {
		return nil
	}
	return session
}

func (r *Repo) RenewNonHumanIdentitySession(_ context.Context, identityID, sid string) (*service.NonHumanIdentitySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	session := r.liveSessionLocked(identityID, sid)
	if session == nil {
		return nil, nil
	}
	if _, within := withExpiries(session, nowMs); !within {
		return nil, nil
	}
	session.RenewedAtMs = nowMs
	read, _ := withExpiries(session, nowMs)
	return read, nil
}

func (r *Repo) ListNonHumanIdentitySessions(_ context.Context, identityID string) ([]*service.NonHumanIdentitySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	sessions := make([]*service.NonHumanIdentitySession, 0)
	for sid := range r.nonHumanIdentitySessions {
		session := r.liveSessionLocked(identityID, sid)
		if session == nil {
			continue
		}
		if read, within := withExpiries(session, nowMs); within {
			sessions = append(sessions, read)
		}
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].CreatedAtMs != sessions[j].CreatedAtMs {
			return sessions[i].CreatedAtMs > sessions[j].CreatedAtMs
		}
		return sessions[i].SID > sessions[j].SID
	})
	return sessions, nil
}

func (r *Repo) RevokeNonHumanIdentitySessions(_ context.Context, identityID, sid string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revokeNonHumanIdentitySessionsLocked(r.nowMs(), func(s *service.NonHumanIdentitySession) bool {
		return s.IdentityID == identityID && (sid == "" || s.SID == sid)
	}), nil
}

// ── State ─────────────────────────────────────────────────────────

func (r *Repo) GetNonHumanIdentityStates(_ context.Context, identityIDs []string) (map[string]*service.NonHumanIdentityState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	states := make(map[string]*service.NonHumanIdentityState, len(identityIDs))
	for _, id := range identityIDs {
		read := service.NonHumanIdentityState{IdentityID: id}
		if state := r.nonHumanIdentityStates[id]; state != nil {
			read = *state
			read.AllowedNetworks = slices.Clone(state.AllowedNetworks)
		}
		states[id] = &read
	}
	return states, nil
}

func (r *Repo) SetNonHumanIdentityAllowedNetworks(_ context.Context, identityID string, networks []string) error {
	const op = "SetNonHumanIdentityAllowedNetworks"
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.accountLocked(identityID) == nil {
		return notAnAccount(op, identityID)
	}
	r.stateLocked(identityID).AllowedNetworks = slices.Clone(networks)
	return nil
}

// ── Suspension and sweeps ─────────────────────────────────────────

// suspendLocked suspends the non-human identity id at nowMs with authority by,
// and revokes its sessions that are not revoked yet. An identity that is
// already deactivated keeps its status, and takes by only when that is above
// the authority it was deactivated with (none recorded is below every
// authority). It reports whether it changed the identity.
func (r *Repo) suspendLocked(id string, nowMs int64, by service.NonHumanIdentityAuthority) bool {
	u := r.users[id]
	state := r.stateLocked(id)
	switch {
	case u.IsActiveNonHumanIdentity():
		u.Status = service.StatusDeactivated
	case !strings.EqualFold(u.Status, service.StatusDeactivated) || !by.Outranks(state.SuspendedBy):
		return false
	}
	u.UpdatedAt, state.SuspendedBy = time.UnixMilli(nowMs), by
	for _, record := range r.sessions {
		if record.UserID == id && record.RevokedAtMs == 0 {
			r.revokeSessionLocked(record.SID, nowMs)
		}
	}
	return true
}

func (r *Repo) SuspendNonHumanIdentities(_ context.Context, ownerUserID string, by service.NonHumanIdentityAuthority) ([]string, error) {
	if !by.Acts() {
		return nil, fmt.Errorf("memory: SuspendNonHumanIdentities: authority %d: %w", by, service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	ids := make([]string, 0)
	for id, u := range r.users {
		if u.IsNonHumanIdentity() && (ownerUserID == "" || u.OwnerUserID == ownerUserID) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	changed := ids[:0]
	for _, id := range ids {
		if r.suspendLocked(id, nowMs, by) {
			changed = append(changed, id)
		}
	}
	return changed, nil
}

func (r *Repo) SuspendNonHumanIdentity(_ context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	if !by.Acts() {
		return false, fmt.Errorf("memory: SuspendNonHumanIdentity: authority %d: %w", by, service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if u := r.users[identityID]; u == nil || !u.IsNonHumanIdentity() {
		return false, nil
	}
	return r.suspendLocked(identityID, r.nowMs(), by), nil
}

func (r *Repo) ReactivateNonHumanIdentity(_ context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	if !by.Acts() {
		return false, fmt.Errorf("memory: ReactivateNonHumanIdentity: authority %d: %w", by, service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[identityID]
	if u == nil || !u.IsNonHumanIdentity() || !strings.EqualFold(u.Status, service.StatusDeactivated) || r.stateLocked(identityID).SuspendedBy.Outranks(by) {
		return false, nil
	}
	before := *u
	u.Status, u.UpdatedAt = service.StatusActive, time.UnixMilli(r.nowMs())
	r.markReactivatedLocked(&before, u)
	return true, nil
}

func (r *Repo) SweepNonHumanIdentities(_ context.Context, policy service.NonHumanIdentitySweepPolicy, limit int) (service.NonHumanIdentitySweep, error) {
	var out service.NonHumanIdentitySweep
	if limit < 1 || limit > service.MaxNonHumanIdentitySweepLimit {
		return out, fmt.Errorf("memory: SweepNonHumanIdentities: limit %d: %w", limit, service.ErrInvalidArgument)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	nowMs := r.nowMs()
	r.sweepAssertionsLocked(nowMs, limit)
	r.sweepKeysLocked(nowMs, limit)
	r.sweepSessionsLocked(nowMs, limit)

	candidates := make(map[string]bool) // id -> orphaned
	for id, u := range r.users {
		if !u.IsActiveNonHumanIdentity() {
			continue
		}
		state := r.nonHumanIdentityStates[id]
		lastActive := u.CreatedAt.UnixMilli()
		if state != nil && state.LastActiveAtMs != 0 {
			lastActive = state.LastActiveAtMs
		}
		switch {
		case state != nil && state.UnownedSinceMs != 0 && nowMs-state.UnownedSinceMs >= policy.OrphanGrace.Milliseconds():
			candidates[id] = true
		case policy.Dormant > 0 && nowMs-lastActive >= policy.Dormant.Milliseconds():
			candidates[id] = false
		}
	}
	ids := make([]string, 0, len(candidates))
	for id := range candidates {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids[:min(limit, len(ids))] {
		r.suspendLocked(id, nowMs, service.NonHumanIdentityAuthoritySweep)
		if candidates[id] {
			out.Orphaned = append(out.Orphaned, id)
		} else {
			out.Dormant = append(out.Dormant, id)
		}
	}
	return out, nil
}

// firstKeys returns up to limit of the keys of m that pick selects, in the
// order less gives.
func firstKeys[K comparable, V any](m map[K]V, limit int, pick func(K, V) bool, less func(a, b K) int) []K {
	var picked []K
	for k, v := range m {
		if pick(k, v) {
			picked = append(picked, k)
		}
	}
	slices.SortFunc(picked, less)
	return picked[:min(limit, len(picked))]
}

// sweepAssertionsLocked deletes up to limit uses of assertions that have
// expired, the earliest first.
func (r *Repo) sweepAssertionsLocked(nowMs int64, limit int) {
	expired := firstKeys(r.nonHumanIdentityAssertions, limit,
		func(_ nonHumanIdentityAssertion, expires int64) bool { return expires <= nowMs },
		func(a, b nonHumanIdentityAssertion) int {
			if c := cmpInt64(r.nonHumanIdentityAssertions[a], r.nonHumanIdentityAssertions[b]); c != 0 {
				return c
			}
			if c := strings.Compare(a.identityID, b.identityID); c != 0 {
				return c
			}
			return strings.Compare(a.jti, b.jti)
		})
	for _, use := range expired {
		delete(r.nonHumanIdentityAssertions, use)
	}
}

// sweepKeysLocked deletes up to limit keys that stopped more than the
// retention ago, the earliest first.
func (r *Repo) sweepKeysLocked(nowMs int64, limit int) {
	stoppedLong := func(_ string, key *service.NonHumanIdentityKey) bool {
		return key.StopsAtMs() < nowMs-service.NonHumanIdentityKeyRetention.Milliseconds()
	}
	for _, id := range firstKeys(r.nonHumanIdentityKeys, limit, stoppedLong, func(a, b string) int {
		ka, kb := r.nonHumanIdentityKeys[a], r.nonHumanIdentityKeys[b]
		if c := cmpInt64(ka.StopsAtMs(), kb.StopsAtMs()); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	}) {
		delete(r.nonHumanIdentityKeys, id)
	}
}

// sweepSessionsLocked deletes up to limit sessions, with their
// SessionRecords, whose SessionRecord is revoked or gone or whose stored
// deadline has come, in sid order.
func (r *Repo) sweepSessionsLocked(nowMs int64, limit int) {
	over := func(_ string, session *service.NonHumanIdentitySession) bool {
		record := r.sessionRecordLocked(session.SID)
		_, within := withExpiries(session, nowMs)
		return record == nil || record.RevokedAtMs != 0 || !within
	}
	for _, sid := range firstKeys(r.nonHumanIdentitySessions, limit, over, strings.Compare) {
		delete(r.nonHumanIdentitySessions, sid)
		for id, record := range r.sessions {
			if record.SID == sid {
				delete(r.sessions, id)
			}
		}
	}
}

func cmpInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

var _ service.NonHumanIdentityRepository = (*Repo)(nil)
