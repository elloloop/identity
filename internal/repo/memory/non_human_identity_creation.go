package memory

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

func (r *Repo) CreateNonHumanIdentity(_ context.Context, request service.NonHumanIdentityCreation) (*service.User, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return request.ApplyToUsers(r.users, r.nonHumanIdentityCreations, r.nextID)
}

func (r *Repo) InvalidateCallerNonHumanIdentityCreations(_ context.Context, callerID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.invalidateNonHumanIdentityCreations(callerID)
	return nil
}

func (r *Repo) invalidateNonHumanIdentityCreations(userID string) {
	service.InvalidateNonHumanIdentityCreationReceipts(r.nonHumanIdentityCreations, userID)
}
