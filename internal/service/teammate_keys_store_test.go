package service

import (
	"bytes"
	"context"
	"slices"
	"sync"
)

// teammateKeyStore is fakeRepo's accounts and sessions with a
// TeammateKeyRepository kept in memory beside them, so the service's rules
// can be driven without a database. It keeps the repository's contract for a
// single caller; the postgres driver, the only real one, is tested against a
// database, registrar credentials included.
type teammateKeyStore struct {
	*fakeRepo
	keyMu      sync.Mutex
	grants     map[string]*HireGrant
	grantUsers map[string]string
	keys       map[string]*TeammateKey
	revoked    map[string]bool
	challenges map[string]*TeammateKeyChallenge
}

func newTeammateKeyStore(repo *fakeRepo) *teammateKeyStore {
	return &teammateKeyStore{fakeRepo: repo, grants: map[string]*HireGrant{}, grantUsers: map[string]string{}, keys: map[string]*TeammateKey{}, revoked: map[string]bool{}, challenges: map[string]*TeammateKeyChallenge{}}
}

func (s *teammateKeyStore) WithProject(string) Repository { return s }

func (s *teammateKeyStore) CreateHireGrant(_ context.Context, grant *HireGrant) error {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := *grant
	s.grants[grant.ID] = &stored
	return nil
}

func (s *teammateKeyStore) keyOfClaim(claimID string) *TeammateKey {
	for _, key := range s.keys {
		if key.ClaimID == claimID {
			return key
		}
	}
	return nil
}

func (s *teammateKeyStore) RegisterTeammateKey(_ context.Context, key *TeammateKey, placementID string) (*TeammateKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if stored := s.keyOfClaim(key.ClaimID); stored != nil {
		found := *stored
		return &found, nil
	}
	if s.revoked[key.ClaimID] {
		return nil, ErrTeammateClaimRevoked
	}
	grant := s.grants[key.GrantID]
	if grant == nil || s.grantUsers[grant.ID] != "" || grant.ExpiresAtMs <= key.CreatedAtMs || grant.TeammateID != key.TeammateID || grant.TeammateOwnerID == "" || grant.TeammateOwnerID != key.TeammateOwnerID || grant.PlacementID != placementID || grant.CompanyID != key.CompanyID {
		return nil, ErrHireGrantRefused
	}
	for _, other := range s.keys {
		if bytes.Equal(other.PublicKey, key.PublicKey) {
			return nil, ErrAlreadyExists
		}
	}
	s.grantUsers[grant.ID] = key.ClaimID
	stored := *key
	stored.OwnerUserID = grant.OwnerUserID
	s.keys[stored.ID] = &stored
	registered := stored
	return &registered, nil
}

func (s *teammateKeyStore) GetTeammateKey(_ context.Context, id string) (*TeammateKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := s.keys[id]
	if stored == nil {
		return nil, nil
	}
	key := *stored
	return &key, nil
}

func (s *teammateKeyStore) ListTeammateKeys(_ context.Context, teammateID, after string, limit int) ([]*TeammateKey, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	var ids []string
	for id, key := range s.keys {
		if key.TeammateID == teammateID && id > after {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	keys := make([]*TeammateKey, 0, min(limit, len(ids)))
	for _, id := range ids[:min(limit, len(ids))] {
		key := *s.keys[id]
		keys = append(keys, &key)
	}
	return keys, nil
}

func (s *teammateKeyStore) RevokeTeammateKey(_ context.Context, claimID, reason string, atMs, nowMs int64) (TeammateKeyRevocation, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	key := s.keyOfClaim(claimID)
	if key == nil {
		changed := !s.revoked[claimID]
		s.revoked[claimID] = true
		return TeammateKeyRevocation{Changed: changed}, nil
	}
	if key.RevokedAtMs != 0 && key.RevokedAtMs <= atMs {
		return TeammateKeyRevocation{KeyID: key.ID, StopsAtMs: key.RevokedAtMs}, nil
	}
	key.RevokedAtMs, key.RevocationReason = atMs, reason
	if atMs <= nowMs {
		for id, challenge := range s.challenges {
			if challenge.KeyID == key.ID {
				delete(s.challenges, id)
			}
		}
	}
	return TeammateKeyRevocation{KeyID: key.ID, StopsAtMs: atMs, Changed: true}, nil
}

func (s *teammateKeyStore) CreateTeammateKeyChallenge(_ context.Context, challenge *TeammateKeyChallenge) error {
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

func (s *teammateKeyStore) GetTeammateKeyChallenge(_ context.Context, id string) (*TeammateKeyChallenge, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	stored := s.challenges[id]
	if stored == nil {
		return nil, nil
	}
	challenge := *stored
	return &challenge, nil
}

func (s *teammateKeyStore) ConsumeTeammateKeyChallenge(_ context.Context, challengeID, keyID string, nowMs int64) (bool, int64, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	challenge, key := s.challenges[challengeID], s.keys[keyID]
	if challenge == nil || key == nil || challenge.KeyID != keyID || challenge.CreatedAtMs > nowMs || challenge.ExpiresAtMs <= nowMs || key.revokedBy(nowMs) {
		return false, 0, nil
	}
	delete(s.challenges, challengeID)
	return true, key.RevokedAtMs, nil
}

func (s *teammateKeyStore) DeleteExpiredTeammateKeyChallenges(context.Context, int64, int) error {
	return nil
}

func (s *teammateKeyStore) DeleteTeammateKeysRevokedBefore(context.Context, int64, int) error {
	return nil
}

func (s *teammateKeyStore) DeleteHireGrantsExpiredBefore(context.Context, int64, int) error {
	return nil
}
