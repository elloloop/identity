package connect

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

func (r *fakeRepo) CreateNonHumanIdentity(_ context.Context, request service.NonHumanIdentityCreation) (*service.User, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return request.ApplyToUsers(r.users, r.nonHumanIdentityCreations, nextID)
}

func (r *fakeRepo) InvalidateCallerNonHumanIdentityCreations(_ context.Context, callerID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	service.InvalidateNonHumanIdentityCreationReceipts(r.nonHumanIdentityCreations, callerID)
	return nil
}

// SuspendNonHumanIdentity records the authority a suspended identity was
// suspended with, the one fact ReactivateNonHumanIdentity reads: the handler
// tests drive only the owner's own lifecycle calls.
func (r *fakeRepo) SuspendNonHumanIdentity(_ context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[identityID]
	if u == nil || !u.IsActiveNonHumanIdentity() {
		return false, nil
	}
	u.Status = service.StatusDeactivated
	if r.suspendedBy == nil {
		r.suspendedBy = make(map[string]service.NonHumanIdentityAuthority)
	}
	r.suspendedBy[identityID] = by
	return true, nil
}

func (r *fakeRepo) ReactivateNonHumanIdentity(_ context.Context, identityID string, by service.NonHumanIdentityAuthority) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[identityID]
	if u == nil || !u.IsNonHumanIdentity() || u.Status != service.StatusDeactivated || r.suspendedBy[identityID].Outranks(by) {
		return false, nil
	}
	u.Status = service.StatusActive
	delete(r.suspendedBy, identityID)
	return true, nil
}
