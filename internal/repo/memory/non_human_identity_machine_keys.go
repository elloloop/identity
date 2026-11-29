package memory

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

//nolint:nilnil // Repository lookups return nil without error when a record does not exist.
func (r *Repo) GetNonHumanIdentityMachineDelegation(_ context.Context, machine, nonHumanIdentity string) (*service.NonHumanIdentityAuthorization, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, grant := range r.nonHumanIdentityAuthorizations {
		if grant.MachineID == machine && grant.NonHumanIdentityID == nonHumanIdentity {
			return grant.Clone(), nil
		}
	}
	return nil, nil
}

func (r *Repo) CreateNonHumanIdentityMachineChallenge(_ context.Context, input *service.NonHumanIdentityMachineChallenge) error {
	if !service.ValidNonHumanIdentityMachineChallenge(input) {
		return service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	machine := r.nonHumanIdentityMachines[input.MachineID]
	if machine == nil || machine.RevokedAtMs != 0 {
		return service.ErrNonHumanIdentityOAuthGrant
	}
	if r.nonHumanIdentityMachineChallenges == nil {
		r.nonHumanIdentityMachineChallenges = make(map[string]*service.NonHumanIdentityMachineChallenge)
	}
	count := 0
	for id, challenge := range r.nonHumanIdentityMachineChallenges {
		if challenge.ExpiresAtMs <= input.CreatedAtMs {
			delete(r.nonHumanIdentityMachineChallenges, id)
		} else if challenge.MachineID == input.MachineID {
			count++
		}
	}
	if r.nonHumanIdentityMachineChallenges[input.ID] != nil {
		return service.ErrAlreadyExists
	}
	if count >= service.MaxNonHumanIdentityMachineChallenges {
		return service.ErrNonHumanIdentityMachineChallengeLimit
	}
	copy := *input
	r.nonHumanIdentityMachineChallenges[input.ID] = &copy
	return nil
}

//nolint:nilnil // A consumed or unknown challenge is an ordinary missing record.
func (r *Repo) GetNonHumanIdentityMachineChallenge(_ context.Context, id string) (*service.NonHumanIdentityMachineChallenge, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	challenge := r.nonHumanIdentityMachineChallenges[id]
	if challenge == nil {
		return nil, nil
	}
	copy := *challenge
	return &copy, nil
}

func (r *Repo) ConsumeNonHumanIdentityMachineChallenge(_ context.Context, id string, now int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	challenge := r.nonHumanIdentityMachineChallenges[id]
	if challenge == nil || challenge.CreatedAtMs > now || challenge.ExpiresAtMs <= now {
		return false, nil
	}
	delete(r.nonHumanIdentityMachineChallenges, id)
	return true, nil
}

func (r *Repo) DeleteExpiredNonHumanIdentityMachineChallenges(_ context.Context, before int64, limit int) error {
	if limit < 1 || limit > 10000 {
		return service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, challenge := range r.nonHumanIdentityMachineChallenges {
		if challenge.ExpiresAtMs <= before {
			delete(r.nonHumanIdentityMachineChallenges, id)
			limit--
			if limit == 0 {
				break
			}
		}
	}
	return nil
}
