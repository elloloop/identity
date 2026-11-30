package service

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"time"
)

// The fake store of non-human identities the service tests run on. It keeps
// the contract (NonHumanIdentityRepository) on the fake's own clock,
// nhiNow, which a test moves with the service's; the conformance suite holds
// the real drivers to the same rules.

func (r *fakeRepo) nhiClock() int64 {
	if r.nhiNow != nil {
		return r.nhiNow()
	}
	return time.Now().UnixMilli()
}

func (r *fakeRepo) nhiInit() {
	if r.nhiKeys == nil {
		r.nhiKeys = make(map[string]*NonHumanIdentityKey)
		r.nhiUses = make(map[[2]string]int64)
		r.nhiSessions = make(map[string]*NonHumanIdentitySession)
		r.nhiStates = make(map[string]*NonHumanIdentityState)
	}
}

func (r *fakeRepo) nhiState(id string) *NonHumanIdentityState {
	st := r.nhiStates[id]
	if st == nil {
		st = &NonHumanIdentityState{IdentityID: id}
		r.nhiStates[id] = st
	}
	return st
}

func (r *fakeRepo) nhiWorking(identityID string, nowMs int64) int {
	n := 0
	for _, k := range r.nhiKeys {
		if k.IdentityID == identityID && k.WorksAt(nowMs) {
			n++
		}
	}
	return n
}

func (r *fakeRepo) nhiHeld(publicKey []byte) bool {
	for _, k := range r.nhiKeys {
		if bytes.Equal(k.PublicKey, publicKey) {
			return true
		}
	}
	return false
}

// nhiOwnerChangedLocked is what the real stores do in the step that changes an
// identity's owner: revoke its keys that work and end its sessions. It returns
// the revoked ids ascending.
func (r *fakeRepo) nhiOwnerChangedLocked(identityID string) []string {
	r.nhiInit()
	now := r.nhiClock()
	revoked := make([]string, 0)
	for id, k := range r.nhiKeys {
		if k.IdentityID == identityID && k.WorksAt(now) {
			k.RevokedAtMs, k.RevocationReason = now, NonHumanIdentityKeyOwnerChanged
			revoked = append(revoked, id)
		}
	}
	slices.Sort(revoked)
	r.nhiRevokeSessionsLocked(func(s *NonHumanIdentitySession) bool { return s.IdentityID == identityID }, now)
	return revoked
}

func (r *fakeRepo) AddNonHumanIdentityKey(_ context.Context, key *NonHumanIdentityKey, ownerUserID string, lifetime time.Duration) (*NonHumanIdentityKey, error) {
	if err := key.CheckNew(lifetime); err != nil {
		return nil, err
	}
	if r.nhiBeforeAdd != nil {
		r.nhiBeforeAdd()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	account := r.users[key.IdentityID]
	if account == nil {
		return nil, ErrNotFound
	}
	if account.OwnerUserID != ownerUserID {
		return nil, ErrNonHumanIdentityOwnerChanged
	}
	now := r.nhiClock()
	if r.nhiWorking(key.IdentityID, now) >= MaxActiveNonHumanIdentityKeys {
		return nil, ErrNonHumanIdentityKeyLimit
	}
	if r.nhiHeld(key.PublicKey) {
		return nil, ErrAlreadyExists
	}
	stored := *key
	stored.CreatedAtMs, stored.ExpiresAtMs = now, now+lifetime.Milliseconds()
	r.nhiKeys[stored.ID] = &stored
	return stored.AsOf(now), nil
}

func (r *fakeRepo) GetNonHumanIdentityKey(_ context.Context, keyID string) (*NonHumanIdentityKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	if k := r.nhiKeys[keyID]; k != nil {
		return k.AsOf(r.nhiClock()), nil
	}
	return nil, nil
}

func (r *fakeRepo) ListNonHumanIdentityKeys(_ context.Context, identityID string) ([]*NonHumanIdentityKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	now := r.nhiClock()
	keys := make([]*NonHumanIdentityKey, 0)
	for _, k := range r.nhiKeys {
		if k.IdentityID == identityID {
			keys = append(keys, k.AsOf(now))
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

// nhiRevokeSessionsLocked revokes the identity's sessions which holds for
// and returns their sids ascending.
func (r *fakeRepo) nhiRevokeSessionsLocked(which func(*NonHumanIdentitySession) bool, nowMs int64) []string {
	ended := make([]string, 0)
	for _, s := range r.nhiSessions {
		if !which(s) {
			continue
		}
		for _, rec := range r.sessions {
			if rec.SID == s.SID && rec.RevokedAtMs == 0 {
				rec.RevokedAtMs = max(1, nowMs)
				ended = append(ended, s.SID)
			}
		}
	}
	slices.Sort(ended)
	return ended
}

func (r *fakeRepo) RevokeNonHumanIdentityKey(_ context.Context, identityID, keyID, reason string) (NonHumanIdentityKeyRevocation, error) {
	if reason == "" {
		return NonHumanIdentityKeyRevocation{}, ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	k := r.nhiKeys[keyID]
	if k == nil || k.IdentityID != identityID {
		return NonHumanIdentityKeyRevocation{}, ErrNotFound
	}
	now := r.nhiClock()
	var out NonHumanIdentityKeyRevocation
	if k.WorksAt(now) {
		k.RevokedAtMs, k.RevocationReason, out.Changed = now, reason, true
	}
	out.Key = k.AsOf(now)
	out.EndedSessions = r.nhiRevokeSessionsLocked(func(s *NonHumanIdentitySession) bool { return s.KeyID == keyID }, now)
	return out, nil
}

// nhiJudgeLocked is UseNonHumanIdentityAssertion's judgement at nowMs.
func (r *fakeRepo) nhiJudgeLocked(use NonHumanIdentityAssertionUse, nowMs int64) NonHumanIdentityRefusal {
	k := r.nhiKeys[use.KeyID]
	switch {
	case k == nil || k.IdentityID != use.IdentityID:
		return NonHumanIdentityRefusedKeyUnknown
	case !k.WorksAt(nowMs):
		return NonHumanIdentityRefusedKeyStopped
	case !r.users[use.IdentityID].IsActiveNonHumanIdentity():
		return NonHumanIdentityRefusedIdentityInactive
	case !use.Within(nowMs):
		return NonHumanIdentityRefusedOutsideWindow
	}
	if _, used := r.nhiUses[[2]string{use.IdentityID, use.JWTID}]; used {
		return NonHumanIdentityRefusedReplayed
	}
	return NonHumanIdentityAccepted
}

func (r *fakeRepo) nhiRecordUseLocked(use NonHumanIdentityAssertionUse, nowMs int64) {
	r.nhiUses[[2]string{use.IdentityID, use.JWTID}] = use.ExpiresAtMs
	r.nhiKeys[use.KeyID].LastUsedAtMs = nowMs
	r.nhiState(use.IdentityID).LastActiveAtMs = nowMs
}

func (r *fakeRepo) UseNonHumanIdentityAssertion(_ context.Context, use NonHumanIdentityAssertionUse) (NonHumanIdentityRefusal, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	now := r.nhiClock()
	refusal := r.nhiJudgeLocked(use, now)
	if refusal == NonHumanIdentityAccepted {
		r.nhiRecordUseLocked(use, now)
	}
	return refusal, nil
}

func (r *fakeRepo) RotateNonHumanIdentityKey(_ context.Context, rotation NonHumanIdentityKeyRotation) (*NonHumanIdentityKeyRotated, NonHumanIdentityRefusal, error) {
	if err := rotation.Check(); err != nil {
		return nil, "", err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	now := r.nhiClock()
	use := rotation.Use
	if refusal := r.nhiJudgeLocked(use, now); refusal != NonHumanIdentityAccepted {
		return nil, refusal, nil
	}
	if last := r.nhiState(use.IdentityID).LastRotatedAtMs; last != 0 && now-last < NonHumanIdentityRotationInterval.Milliseconds() {
		return nil, NonHumanIdentityRefusedRotatedRecently, nil
	}
	if r.nhiWorking(use.IdentityID, now) >= MaxActiveNonHumanIdentityKeys {
		return nil, NonHumanIdentityRefusedKeyLimit, nil
	}
	if r.nhiHeld(rotation.Next.PublicKey) {
		return nil, NonHumanIdentityRefusedKeyExists, nil
	}
	if !rotation.Admitted() {
		return nil, NonHumanIdentityRefusedRateLimited, nil
	}
	r.nhiRecordUseLocked(use, now)
	next := *rotation.Next
	next.CreatedAtMs, next.ExpiresAtMs = now, now+rotation.Lifetime.Milliseconds()
	r.nhiKeys[next.ID] = &next
	previous := r.nhiKeys[use.KeyID]
	previous.ExpiresAtMs = min(previous.ExpiresAtMs, now+rotation.Overlap.Milliseconds())
	r.nhiState(use.IdentityID).LastRotatedAtMs = now
	return &NonHumanIdentityKeyRotated{Next: next.AsOf(now), Previous: previous.AsOf(now)}, NonHumanIdentityAccepted, nil
}

func (r *fakeRepo) CreateNonHumanIdentitySession(_ context.Context, session *NonHumanIdentitySession, limits NonHumanIdentitySessionLimits) (*NonHumanIdentitySession, error) {
	if err := session.CheckNew(limits); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	if r.users[session.IdentityID] == nil {
		return nil, ErrNotFound
	}
	if !r.users[session.IdentityID].IsActiveNonHumanIdentity() {
		return nil, ErrNonHumanIdentityNotActive
	}
	if err := r.nhiTenantRefused[session.TenantID]; session.TenantID != "" && err != nil {
		return nil, err
	}
	key := r.nhiKeys[session.KeyID]
	if key == nil {
		return nil, ErrNotFound
	}
	if key.IdentityID != session.IdentityID {
		return nil, ErrInvalidArgument
	}
	if !key.WorksAt(r.nhiClock()) {
		return nil, ErrNonHumanIdentityKeyNotLive
	}
	if _, exists := r.nhiSessions[session.SID]; exists {
		return nil, ErrAlreadyExists
	}
	now := r.nhiClock()
	stored := *session
	stored.CreatedAtMs, stored.RenewedAtMs, stored.IdleTimeoutMs = now, now, limits.Idle.Milliseconds()
	stored.ExpiresAtMs = 0
	if limits.Absolute > 0 {
		stored.ExpiresAtMs = now + limits.Absolute.Milliseconds()
	}
	r.nhiSessions[stored.SID] = &stored
	if r.sessions == nil {
		r.sessions = make(map[string]*SessionRecord)
	}
	r.sessions[stored.SID] = &SessionRecord{SID: stored.SID, UserID: stored.IdentityID, CreatedAtMs: now}
	out := stored
	out.Within(now)
	return &out, nil
}

// nhiLiveLocked reports whether the session's SessionRecord is there and
// not revoked.
func (r *fakeRepo) nhiLiveLocked(sid string) bool {
	for _, rec := range r.sessions {
		if rec.SID == sid {
			return rec.RevokedAtMs == 0
		}
	}
	return false
}

func (r *fakeRepo) RenewNonHumanIdentitySession(_ context.Context, identityID, sid string) (*NonHumanIdentitySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	s := r.nhiSessions[sid]
	now := r.nhiClock()
	if s == nil || s.IdentityID != identityID || !r.nhiLiveLocked(sid) || !s.Within(now) {
		return nil, nil
	}
	s.RenewedAtMs = now
	out := *s
	out.Within(now)
	return &out, nil
}

func (r *fakeRepo) ListNonHumanIdentitySessions(_ context.Context, identityID string) ([]*NonHumanIdentitySession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	now := r.nhiClock()
	out := make([]*NonHumanIdentitySession, 0)
	for _, s := range r.nhiSessions {
		live := *s
		if s.IdentityID == identityID && r.nhiLiveLocked(s.SID) && live.Within(now) {
			out = append(out, &live)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAtMs != out[j].CreatedAtMs {
			return out[i].CreatedAtMs > out[j].CreatedAtMs
		}
		return out[i].SID > out[j].SID
	})
	return out, nil
}

func (r *fakeRepo) RevokeNonHumanIdentitySessions(_ context.Context, identityID, sid string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	return r.nhiRevokeSessionsLocked(func(s *NonHumanIdentitySession) bool {
		return s.IdentityID == identityID && (sid == "" || s.SID == sid)
	}, r.nhiClock()), nil
}

func (r *fakeRepo) GetNonHumanIdentityStates(_ context.Context, ids []string) (map[string]*NonHumanIdentityState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	out := make(map[string]*NonHumanIdentityState, len(ids))
	for _, id := range ids {
		state := NonHumanIdentityState{IdentityID: id}
		if st := r.nhiStates[id]; st != nil {
			state = *st
			state.AllowedNetworks = slices.Clone(st.AllowedNetworks)
		}
		out[id] = &state
	}
	return out, nil
}

func (r *fakeRepo) SetNonHumanIdentityAllowedNetworks(_ context.Context, identityID string, networks []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	if r.users[identityID] == nil {
		return ErrNotFound
	}
	r.nhiState(identityID).AllowedNetworks = slices.Clone(networks)
	return nil
}

// nhiSuspendLocked suspends with authority by each active identity which
// holds for, at most limit of them (0 for all), in id order. With raise, an
// identity already suspended by a lower authority takes by too.
func (r *fakeRepo) nhiSuspendLocked(which func(*User) bool, limit int, nowMs int64, by NonHumanIdentityAuthority, raise bool) []string {
	var ids []string
	for id, u := range r.users {
		recorded := r.nhiState(id).SuspendedBy
		raised := raise && u.IsNonHumanIdentity() && u.Status == StatusDeactivated && recorded != NonHumanIdentityAuthorityNone && by.Outranks(recorded)
		if (u.IsActiveNonHumanIdentity() || raised) && which(u) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	for _, id := range ids {
		u := r.users[id]
		u.Status, u.UpdatedAt = StatusDeactivated, time.UnixMilli(nowMs)
		r.nhiState(id).SuspendedBy = by
		for _, rec := range r.sessions {
			if rec.UserID == id && rec.RevokedAtMs == 0 {
				rec.RevokedAtMs = nowMs
			}
		}
	}
	if ids == nil {
		ids = make([]string, 0)
	}
	return ids
}

func (r *fakeRepo) SuspendNonHumanIdentities(_ context.Context, ownerUserID string, by NonHumanIdentityAuthority) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	return r.nhiSuspendLocked(func(u *User) bool { return ownerUserID == "" || u.OwnerUserID == ownerUserID }, 0, r.nhiClock(), by, true), nil
}

func (r *fakeRepo) SuspendNonHumanIdentity(_ context.Context, identityID string, by NonHumanIdentityAuthority) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	return len(r.nhiSuspendLocked(func(u *User) bool { return u.ID == identityID }, 0, r.nhiClock(), by, true)) > 0, nil
}

// ReactivateNonHumanIdentity is the conditional write. nhiBeforeReactivate,
// when set, runs first, as another caller's write that lands between the
// service's read and this write.
func (r *fakeRepo) ReactivateNonHumanIdentity(_ context.Context, identityID string, by NonHumanIdentityAuthority) (bool, error) {
	if hook := r.nhiBeforeReactivate; hook != nil {
		hook()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	u := r.users[identityID]
	if u == nil || !u.IsNonHumanIdentity() || u.Status != StatusDeactivated || r.nhiState(identityID).SuspendedBy.Outranks(by) {
		return false, nil
	}
	u.Status, u.UpdatedAt = StatusActive, time.UnixMilli(r.nhiClock())
	r.nhiState(identityID).SuspendedBy = NonHumanIdentityAuthorityNone
	return true, nil
}

func (r *fakeRepo) SweepNonHumanIdentities(_ context.Context, policy NonHumanIdentitySweepPolicy, limit int) (NonHumanIdentitySweep, error) {
	if limit < 1 || limit > MaxNonHumanIdentitySweepLimit {
		return NonHumanIdentitySweep{}, ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nhiInit()
	now := r.nhiClock()
	orphaned := func(u *User) bool {
		st := r.nhiStates[u.ID]
		return st != nil && st.UnownedSinceMs != 0 && now-st.UnownedSinceMs >= policy.OrphanGrace.Milliseconds()
	}
	dormant := func(u *User) bool {
		since := u.CreatedAt.UnixMilli()
		if st := r.nhiStates[u.ID]; st != nil && st.LastActiveAtMs != 0 {
			since = st.LastActiveAtMs
		}
		return policy.Dormant > 0 && now-since >= policy.Dormant.Milliseconds()
	}
	var out NonHumanIdentitySweep
	for _, id := range r.nhiSuspendLocked(func(u *User) bool { return orphaned(u) || dormant(u) }, limit, now, NonHumanIdentityAuthoritySweep, false) {
		if st := r.nhiStates[id]; st != nil && st.UnownedSinceMs != 0 && now-st.UnownedSinceMs >= policy.OrphanGrace.Milliseconds() {
			out.Orphaned = append(out.Orphaned, id)
		} else {
			out.Dormant = append(out.Dormant, id)
		}
	}
	for sid, s := range r.nhiSessions {
		if !r.nhiLiveLocked(sid) || !s.Within(now) {
			delete(r.nhiSessions, sid)
		}
	}
	return out, nil
}
