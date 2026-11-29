package service

import (
	"bytes"
	"context"
	"slices"
	"sync"
)

// nonHumanIdentityKeyStore is fakeRepo's accounts and sessions with an
// NonHumanIdentityKeyRepository kept in memory beside them, so the service's
// rules can be driven without a database. It keeps the repository's contract
// for a single caller; the postgres driver, the only real one, is tested
// against a database, provisioner credentials included.
type nonHumanIdentityKeyStore struct {
	*fakeRepo
	keyMu         sync.Mutex
	approvals     map[string]*NonHumanIdentityKeyApproval
	approvalUsers map[string]string
	keys          map[string]*NonHumanIdentityKey
	revoked       map[string]bool
	challenges    map[string]*NonHumanIdentityKeyChallenge
}

func newNonHumanIdentityKeyStore(repo *fakeRepo) *nonHumanIdentityKeyStore {
	return &nonHumanIdentityKeyStore{fakeRepo: repo, approvals: map[string]*NonHumanIdentityKeyApproval{}, approvalUsers: map[string]string{}, keys: map[string]*NonHumanIdentityKey{}, revoked: map[string]bool{}, challenges: map[string]*NonHumanIdentityKeyChallenge{}}
}

func (s *nonHumanIdentityKeyStore) WithProject(string) Repository { return s }

func (s *nonHumanIdentityKeyStore) CreateNonHumanIdentityKeyApproval(_ context.Context, approval *NonHumanIdentityKeyApproval) error {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := *approval
	s.approvals[approval.ID] = &stored
	return nil
}

func (s *nonHumanIdentityKeyStore) keyOfExternalID(externalID string) *NonHumanIdentityKey {
	for _, key := range s.keys {
		if key.ExternalID == externalID {
			return key
		}
	}
	return nil
}

func (s *nonHumanIdentityKeyStore) RegisterNonHumanIdentityKey(_ context.Context, key *NonHumanIdentityKey) (*NonHumanIdentityKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if stored := s.keyOfExternalID(key.ExternalID); stored != nil {
		found := *stored
		return &found, nil
	}
	if s.revoked[key.ExternalID] {
		return nil, ErrNonHumanIdentityKeyExternalIDRevoked
	}
	approval := s.approvals[key.ApprovalID]
	if approval == nil || s.approvalUsers[approval.ID] != "" || approval.ExpiresAtMs <= key.CreatedAtMs || approval.NonHumanIdentityID != key.NonHumanIdentityID || approval.NonHumanIdentityOwnerUserID == "" || approval.NonHumanIdentityOwnerUserID != key.NonHumanIdentityOwnerUserID || !hasEveryLabel(key.Labels, approval.Labels) {
		return nil, ErrNonHumanIdentityKeyApprovalRefused
	}
	for _, other := range s.keys {
		if bytes.Equal(other.PublicKey, key.PublicKey) {
			return nil, ErrAlreadyExists
		}
	}
	s.approvalUsers[approval.ID] = key.ExternalID
	stored := *key
	stored.ApprovedByUserID = approval.ApprovedByUserID
	s.keys[stored.ID] = &stored
	registered := stored
	return &registered, nil
}

// hasEveryLabel reports whether labels carries every one of wanted with the
// same value.
func hasEveryLabel(labels, wanted map[string]string) bool {
	for name, value := range wanted {
		if got, ok := labels[name]; !ok || got != value {
			return false
		}
	}
	return true
}

func (s *nonHumanIdentityKeyStore) GetNonHumanIdentityKey(_ context.Context, id string) (*NonHumanIdentityKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := s.keys[id]
	if stored == nil {
		return nil, nil
	}
	key := *stored
	return &key, nil
}

func (s *nonHumanIdentityKeyStore) ListNonHumanIdentityKeys(_ context.Context, nonHumanIdentityID, after string, limit int) ([]*NonHumanIdentityKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	var ids []string
	for id, key := range s.keys {
		if key.NonHumanIdentityID == nonHumanIdentityID && id > after {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	keys := make([]*NonHumanIdentityKey, 0, min(limit, len(ids)))
	for _, id := range ids[:min(limit, len(ids))] {
		key := *s.keys[id]
		keys = append(keys, &key)
	}
	return keys, nil
}

func (s *nonHumanIdentityKeyStore) RevokeNonHumanIdentityKey(_ context.Context, externalID, reason string, atMs, nowMs int64) (NonHumanIdentityKeyRevocation, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	key := s.keyOfExternalID(externalID)
	if key == nil {
		changed := !s.revoked[externalID]
		s.revoked[externalID] = true
		return NonHumanIdentityKeyRevocation{Changed: changed}, nil
	}
	if key.RevokedAtMs != 0 && key.RevokedAtMs <= atMs {
		return NonHumanIdentityKeyRevocation{KeyID: key.ID, StopsAtMs: key.RevokedAtMs}, nil
	}
	key.RevokedAtMs, key.RevocationReason = atMs, reason
	if atMs <= nowMs {
		for id, challenge := range s.challenges {
			if challenge.KeyID == key.ID {
				delete(s.challenges, id)
			}
		}
	}
	return NonHumanIdentityKeyRevocation{KeyID: key.ID, StopsAtMs: atMs, Changed: true}, nil
}

func (s *nonHumanIdentityKeyStore) CreateNonHumanIdentityKeyChallenge(_ context.Context, challenge *NonHumanIdentityKeyChallenge) error {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	key := s.keys[challenge.KeyID]
	if key == nil || key.revokedBy(challenge.CreatedAtMs) {
		return ErrUnauthenticated
	}
	stored := *challenge
	s.challenges[challenge.ID] = &stored
	return nil
}

func (s *nonHumanIdentityKeyStore) GetNonHumanIdentityKeyChallenge(_ context.Context, id string) (*NonHumanIdentityKeyChallenge, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := s.challenges[id]
	if stored == nil {
		return nil, nil
	}
	challenge := *stored
	return &challenge, nil
}

func (s *nonHumanIdentityKeyStore) ConsumeNonHumanIdentityKeyChallenge(_ context.Context, challengeID, keyID string, nowMs int64) (bool, int64, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	challenge, key := s.challenges[challengeID], s.keys[keyID]
	if challenge == nil || key == nil || challenge.KeyID != keyID || challenge.CreatedAtMs > nowMs || challenge.ExpiresAtMs <= nowMs || key.revokedBy(nowMs) {
		return false, 0, nil
	}
	delete(s.challenges, challengeID)
	return true, key.RevokedAtMs, nil
}

func (s *nonHumanIdentityKeyStore) DeleteExpiredNonHumanIdentityKeyChallenges(context.Context, int64, int) error {
	return nil
}

func (s *nonHumanIdentityKeyStore) DeleteNonHumanIdentityKeysRevokedBefore(context.Context, int64, int) error {
	return nil
}

func (s *nonHumanIdentityKeyStore) DeleteNonHumanIdentityKeyApprovalsExpiredBefore(context.Context, int64, int) error {
	return nil
}
