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
