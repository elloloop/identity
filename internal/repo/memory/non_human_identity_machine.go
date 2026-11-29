package memory

import (
	"context"
	"sort"

	"github.com/elloloop/identity/internal/service"
)

var _ service.NonHumanIdentityMachineRepository = (*Repo)(nil)

func (r *Repo) CreateNonHumanIdentityMachine(_ context.Context, input *service.NonHumanIdentityMachine, fingerprint string) (*service.NonHumanIdentityMachine, error) {
	if err := service.ValidateNonHumanIdentityMachine(input); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.oauthAuthorityLocked(input.OwnerID, "", input.RegistrationSID, input.ClientID)
	if !a.ValidMachineRegistration(input) || a.Fingerprint() != fingerprint {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	if initial := r.nonHumanIdentityMachineRegistrations[input.ID]; initial != nil {
		if service.SameNonHumanIdentityMachineRegistration(initial, input) {
			return r.nonHumanIdentityMachines[input.ID].Clone(), nil
		}
		current := r.nonHumanIdentityMachines[input.ID]
		// A revoked registration is replaced when the same owner registers the
		// installation again with a key it has never held
		// (service.RenewedNonHumanIdentityMachine).
		renewed, err := service.RenewedNonHumanIdentityMachine(current, input)
		if err != nil {
			return nil, err
		}
		for id, c := range r.nonHumanIdentityMachineChallenges {
			if c.MachineID == input.ID {
				delete(r.nonHumanIdentityMachineChallenges, id)
			}
		}
		if current.RenewedAfterRevokedAtMs != 0 {
			for _, child := range r.nonHumanIdentityAuthorizations {
				if child.MachineID == input.ID && child.RevokedAtMs == current.RenewedAfterRevokedAtMs {
					child.RevokedAtMs = current.RevokedAtMs
					child.Revision++
				}
			}
		}
		r.nonHumanIdentityMachineRegistrations[input.ID] = input.Clone()
		r.nonHumanIdentityMachines[input.ID] = renewed
		return renewed.Clone(), nil
	}
	r.nonHumanIdentityMachineRegistrations[input.ID] = input.Clone()
	r.nonHumanIdentityMachines[input.ID] = input.Clone()
	return input.Clone(), nil
}

func (r *Repo) GetNonHumanIdentityMachine(_ context.Context, id string) (*service.NonHumanIdentityMachine, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nonHumanIdentityMachines[id].Clone(), nil
}

func (r *Repo) ListNonHumanIdentityMachines(_ context.Context, owner, after string, limit int) ([]*service.NonHumanIdentityMachine, error) {
	if owner == "" || limit < 1 || limit > service.MaxNonHumanIdentityOAuthListLimit {
		return nil, service.ErrInvalidArgument
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0)
	for id, m := range r.nonHumanIdentityMachines {
		if m.OwnerID == owner && id > after {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	out := make([]*service.NonHumanIdentityMachine, 0, len(ids))
	for _, id := range ids {
		out = append(out, r.nonHumanIdentityMachines[id].Clone())
	}
	return out, nil
}

func (r *Repo) MutateNonHumanIdentityMachine(_ context.Context, id string, m service.NonHumanIdentityMachineMutation) (*service.NonHumanIdentityMachine, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	current := r.nonHumanIdentityMachines[id]
	next, err := service.ApplyNonHumanIdentityMachineMutation(current, m)
	if err != nil {
		return nil, err
	}
	if m.Operation != service.NonHumanIdentityMachineRevoke {
		a := r.oauthAuthorityLocked(current.OwnerID, "", "", current.ClientID)
		if !a.ValidMachine(current) {
			return nil, service.ErrNonHumanIdentityOAuthGrant
		}
	}
	r.nonHumanIdentityMachines[id] = next
	for _, g := range r.nonHumanIdentityAuthorizations {
		if g.MachineID == id && g.RevokedAtMs == 0 && !next.Allows(g.NonHumanIdentityID) {
			g.RevokedAtMs = m.AtMs
			g.Revision++
		}
	}
	return next.Clone(), nil
}

func (r *Repo) NonHumanIdentityMachineAuthority(_ context.Context, id, nonHumanIdentity string) (service.NonHumanIdentityOAuthAuthority, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.nonHumanIdentityMachines[id]
	if m == nil {
		return service.NonHumanIdentityOAuthAuthority{}, nil
	}
	a := r.oauthAuthorityLocked(m.OwnerID, nonHumanIdentity, "", m.ClientID)
	a.Machine = m.Clone()
	return a, nil
}

func (r *Repo) EnsureNonHumanIdentityMachineDelegation(_ context.Context, id string, candidate *service.NonHumanIdentityAuthorization, hash, fingerprint string) (*service.NonHumanIdentityAuthorization, error) {
	if candidate == nil {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.nonHumanIdentityMachines[id]
	if m == nil {
		return nil, service.ErrNonHumanIdentityOAuthGrant
	}
	a := r.oauthAuthorityLocked(m.OwnerID, candidate.NonHumanIdentityID, "", m.ClientID)
	a.Machine = m.Clone()
	if err := service.ValidateMachineDelegation(m, a, candidate, hash, fingerprint); err != nil {
		return nil, err
	}
	for _, child := range r.nonHumanIdentityAuthorizations {
		if child.MachineID == id && child.NonHumanIdentityID == candidate.NonHumanIdentityID {
			if renewed, renews, renewErr := service.RenewedNonHumanIdentityMachineDelegation(m, child, candidate); renews {
				if renewErr != nil {
					return nil, renewErr
				}
				for _, other := range r.nonHumanIdentityAuthorizations {
					if other != child && other.MachineID == id && other.MachinePublicKey == candidate.MachinePublicKey {
						return nil, service.ErrAlreadyExists
					}
				}
				r.nonHumanIdentityAuthorizations[child.ID] = renewed
				return renewed.Clone(), nil
			}
			if !a.Valid(child) || child.MachinePublicKey != candidate.MachinePublicKey {
				return nil, service.ErrNonHumanIdentityOAuthGrant
			}
			return child.Clone(), nil
		}
	}
	if r.nonHumanIdentityAuthorizations == nil {
		r.nonHumanIdentityAuthorizations = make(map[string]*service.NonHumanIdentityAuthorization)
		r.nonHumanIdentityOAuthCodes = make(map[string]string)
		r.nonHumanIdentityOAuthRefresh = make(map[string]*service.NonHumanIdentityOAuthRefresh)
	}
	if r.nonHumanIdentityAuthorizations[candidate.ID] != nil {
		return nil, service.ErrAlreadyExists
	}
	for _, other := range r.nonHumanIdentityAuthorizations {
		if other.MachineID == id && other.MachinePublicKey == candidate.MachinePublicKey {
			return nil, service.ErrAlreadyExists
		}
	}
	r.nonHumanIdentityAuthorizations[candidate.ID] = candidate.Clone()
	return candidate.Clone(), nil
}

func (r *Repo) revokeNonHumanIdentityMachineLocked(m *service.NonHumanIdentityMachine, atMs int64) {
	if m.RevokedAtMs == 0 {
		m.RevokedAtMs = atMs
		m.Revision++
	}
	for _, child := range r.nonHumanIdentityAuthorizations {
		if child.MachineID == m.ID && child.RevokedAtMs == 0 {
			child.RevokedAtMs = atMs
			child.Revision++
		}
	}
}
