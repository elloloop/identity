package service

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"sync"
	"time"
)

// NonHumanIdentityKeyMemory is a NonHumanIdentityKeyRepository that keeps one
// project's keys in memory. It is the memory driver's key store, kept here
// so that the rules of this package are tested on the store a deployment can
// run rather than on a copy of it. Its clock is the one it is given.
type NonHumanIdentityKeyMemory struct {
	mu         sync.Mutex
	now        func() time.Time
	approvals  map[string]*NonHumanIdentityKeyApproval
	keys       map[string]*NonHumanIdentityKey
	ended      map[string]int64
	assertions map[string]map[string]int64
}

// NewNonHumanIdentityKeyMemory returns an empty store whose clock is now.
func NewNonHumanIdentityKeyMemory(now func() time.Time) *NonHumanIdentityKeyMemory {
	return &NonHumanIdentityKeyMemory{now: now, approvals: map[string]*NonHumanIdentityKeyApproval{}, keys: map[string]*NonHumanIdentityKey{}, ended: map[string]int64{}, assertions: map[string]map[string]int64{}}
}

func (m *NonHumanIdentityKeyMemory) nowMs() int64 { return m.now().UnixMilli() }

func cloneNonHumanIdentityKeyApproval(approval *NonHumanIdentityKeyApproval) *NonHumanIdentityKeyApproval {
	stored := *approval
	stored.Labels = maps.Clone(approval.Labels)
	stored.PublicKeySHA256 = bytes.Clone(approval.PublicKeySHA256)
	return &stored
}

func (m *NonHumanIdentityKeyMemory) CreateNonHumanIdentityKeyApproval(_ context.Context, approval *NonHumanIdentityKeyApproval) (*NonHumanIdentityKeyApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.approvals[approval.ID]; exists {
		return nil, ErrAlreadyExists
	}
	stored := cloneNonHumanIdentityKeyApproval(approval)
	stored.CreatedAtMs = m.nowMs()
	stored.ExpiresAtMs = stored.CreatedAtMs + NonHumanIdentityKeyApprovalLifetime.Milliseconds()
	stored.UsedExternalID = ""
	m.approvals[stored.ID] = stored
	return cloneNonHumanIdentityKeyApproval(stored), nil
}

func (m *NonHumanIdentityKeyMemory) GetNonHumanIdentityKeyApproval(_ context.Context, id string) (*NonHumanIdentityKeyApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	approval := m.approvals[id]
	if approval == nil {
		return nil, nil
	}
	return cloneNonHumanIdentityKeyApproval(approval), nil
}

func (m *NonHumanIdentityKeyMemory) keyOfExternalID(externalID string) *NonHumanIdentityKey {
	for _, key := range m.keys {
		if key.ExternalID == externalID {
			return key
		}
	}
	return nil
}

func (m *NonHumanIdentityKeyMemory) RegisterNonHumanIdentityKey(_ context.Context, key *NonHumanIdentityKey, maxLifetime time.Duration) (*NonHumanIdentityKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowMs()
	if stored := m.keyOfExternalID(key.ExternalID); stored != nil {
		return stored.AsOf(now), nil
	}
	if _, ended := m.ended[key.ExternalID]; ended {
		return nil, ErrNonHumanIdentityKeyExternalIDRevoked
	}
	approval := m.approvals[key.ApprovalID]
	if approval == nil || approval.UsedExternalID != "" || approval.ExpiresAtMs <= now || approval.Mismatch(key) != "" {
		return nil, ErrNonHumanIdentityKeyApprovalRefused
	}
	for _, other := range m.keys {
		if bytes.Equal(other.PublicKey, key.PublicKey) {
			return nil, ErrAlreadyExists
		}
	}
	approval.UsedExternalID = key.ExternalID
	stored := key.AsOf(0)
	if stored.Labels == nil {
		stored.Labels = map[string]string{}
	}
	stored.CreatedAtMs = now
	stored.ExpiresAtMs = now + NonHumanIdentityKeyLifetime(approval.Lifetime, maxLifetime).Milliseconds()
	stored.RevokedAtMs, stored.RevocationReason = 0, ""
	m.keys[stored.ID] = stored
	return stored.AsOf(now), nil
}

func (m *NonHumanIdentityKeyMemory) GetNonHumanIdentityKey(_ context.Context, id string) (*NonHumanIdentityKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := m.keys[id]
	if key == nil {
		return nil, nil
	}
	return key.AsOf(m.nowMs()), nil
}

func (m *NonHumanIdentityKeyMemory) ListNonHumanIdentityKeys(_ context.Context, agentUserID, after string, limit int) ([]*NonHumanIdentityKey, error) {
	if agentUserID == "" || limit < 1 || limit > MaxNonHumanIdentityKeyListLimit {
		return nil, ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowMs()
	keys := make([]*NonHumanIdentityKey, 0)
	for _, id := range slices.Sorted(maps.Keys(m.keys)) {
		if key := m.keys[id]; key.AgentUserID == agentUserID && id > after && len(keys) < limit {
			keys = append(keys, key.AsOf(now))
		}
	}
	return keys, nil
}

func (m *NonHumanIdentityKeyMemory) RevokeNonHumanIdentityKey(_ context.Context, externalID, reason string, deadlineMs int64) (NonHumanIdentityKeyRevocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowMs()
	if deadlineMs > now+MaxNonHumanIdentityKeyDrain.Milliseconds() {
		return NonHumanIdentityKeyRevocation{}, ErrInvalidArgument
	}
	at := max(deadlineMs, now)
	key := m.keyOfExternalID(externalID)
	if key == nil {
		_, ended := m.ended[externalID]
		if !ended {
			m.ended[externalID] = now
		}
		return NonHumanIdentityKeyRevocation{Changed: !ended}, nil
	}
	if at >= key.StopsAtMs() {
		return NonHumanIdentityKeyRevocation{KeyID: key.ID, StopsAtMs: key.StopsAtMs()}, nil
	}
	key.RevokedAtMs, key.RevocationReason = at, reason
	return NonHumanIdentityKeyRevocation{KeyID: key.ID, StopsAtMs: at, Changed: true, Scheduled: at > now}, nil
}

func (m *NonHumanIdentityKeyMemory) UseNonHumanIdentityKeyAssertion(_ context.Context, use NonHumanIdentityKeyAssertionUse) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowMs()
	key := m.keys[use.KeyID]
	if key == nil || now >= key.StopsAtMs() || use.NotBeforeMs-NonHumanIdentityKeyAssertionLead.Milliseconds() > now || now >= use.ExpiresAtMs {
		return 0, false, nil
	}
	used := m.assertions[key.ID]
	if _, replayed := used[use.JWTID]; replayed {
		return 0, false, nil
	}
	if used == nil {
		used = map[string]int64{}
		m.assertions[key.ID] = used
	}
	used[use.JWTID] = use.ExpiresAtMs
	return key.StopsAtMs(), true, nil
}

// End is what a store does to keys where it ends agent machines (see
// NonHumanIdentityKeyRepository): for the accounts userIDs, or for the whole
// project when userIDs is nil, it deletes the unused approvals that stand on
// them and makes each key that stands on them and still works stop now, for
// reason. It returns the keys it stopped.
func (m *NonHumanIdentityKeyMemory) End(userIDs []string, reason string) []*NonHumanIdentityKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	stands := func(ids ...string) bool {
		return userIDs == nil || slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(userIDs, id) })
	}
	for id, approval := range m.approvals {
		if approval.UsedExternalID == "" && stands(approval.AgentUserID, approval.AgentOwnerUserID, approval.ApprovedByUserID) {
			delete(m.approvals, id)
		}
	}
	now := m.nowMs()
	var stopped []*NonHumanIdentityKey
	for _, id := range slices.Sorted(maps.Keys(m.keys)) {
		key := m.keys[id]
		if now < key.StopsAtMs() && stands(key.AgentUserID, key.AgentOwnerUserID, key.ApprovedByUserID) {
			key.RevokedAtMs, key.RevocationReason = now, reason
			stopped = append(stopped, key.AsOf(now))
		}
	}
	return stopped
}

func (m *NonHumanIdentityKeyMemory) SweepNonHumanIdentityKeys(_ context.Context, limit int) error {
	if limit < 1 || limit > MaxNonHumanIdentityKeySweepLimit {
		return ErrInvalidArgument
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowMs()
	swept := 0
	for keyID, used := range m.assertions {
		for id, expiresAtMs := range used {
			if expiresAtMs <= now && swept < limit {
				delete(used, id)
				swept++
			}
		}
		if len(used) == 0 {
			delete(m.assertions, keyID)
		}
	}
	sweep(m.approvals, limit, func(approval *NonHumanIdentityKeyApproval) bool { return approval.ExpiresAtMs <= now })
	kept := now - NonHumanIdentityKeyRetention.Milliseconds()
	for _, id := range sweep(m.keys, limit, func(key *NonHumanIdentityKey) bool { return key.StopsAtMs() < kept }) {
		delete(m.assertions, id)
	}
	sweep(m.ended, limit, func(endedAtMs int64) bool { return endedAtMs < kept })
	return nil
}

// sweep deletes up to limit entries of rows that gone holds for, in key
// order, and returns the keys it deleted.
func sweep[V any](rows map[string]V, limit int, gone func(V) bool) []string {
	var deleted []string
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		if len(deleted) < limit && gone(rows[id]) {
			delete(rows, id)
			deleted = append(deleted, id)
		}
	}
	return deleted
}
