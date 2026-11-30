package service

import (
	"context"
	"strings"
	"testing"

	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
	"github.com/stretchr/testify/require"
)

func (r *fakeRepo) CreateNonHumanIdentity(_ context.Context, request NonHumanIdentityCreation) (*User, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return request.ApplyToUsers(r.users, r.nonHumanIdentityCreations, nextNodeID)
}

func (r *fakeRepo) InvalidateCallerNonHumanIdentityCreations(_ context.Context, callerID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	InvalidateNonHumanIdentityCreationReceipts(r.nonHumanIdentityCreations, callerID)
	return nil
}

func TestCreateNonHumanIdentityRetryNormalizesAndEmitsOnce(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := nonHumanIdentityCapContext(1)
	first, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), " Helper ", " https://example.com/avatar.png ", "", "stable-create")
	require.NoError(t, err)
	replay, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Helper", "https://example.com/avatar.png", f.owner.ID, "stable-create")
	require.NoError(t, err)
	require.Equal(t, first.ID, replay.ID)
	count := 0
	for _, event := range f.pub.events {
		if event.Type == events.EventUserCreated {
			count++
		}
	}
	require.Equal(t, 1, count)
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Different", "https://example.com/avatar.png", "", "stable-create")
	require.ErrorIs(t, err, ErrAlreadyExists)
	f.setStatus(f.owner.ID, StatusDeactivated)
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Helper", "https://example.com/avatar.png", "", "stable-create")
	require.ErrorIs(t, err, ErrAccountNotActive)
}

func TestNonHumanIdentityCreationKeyAndFingerprint(t *testing.T) {
	for _, key := range []string{strings.Repeat("x", 129), "a\nb", string([]byte{0xff})} {
		require.ErrorIs(t, validateNonHumanIdentityCreationKey(key), ErrInvalidArgument)
	}
	require.NoError(t, validateNonHumanIdentityCreationKey("opaque : request"))
	require.NotEqual(t, nonHumanIdentityCreationFingerprint("ab", "c"), nonHumanIdentityCreationFingerprint("a", "bc"))
}

func TestNonHumanIdentityCreationAuthorityLoss(t *testing.T) {
	original := &User{Kind: UserKindNonHuman, OwnerUserID: "owner", Status: StatusActive, Role: RoleMember}
	for _, change := range []func(*User){func(u *User) { u.OwnerUserID = "other" }, func(u *User) { u.Status = StatusDeactivated }, func(u *User) { u.IsAnonymous = true }, func(u *User) { u.MergedIntoUserID = "other" }} {
		copy := *original
		change(&copy)
		require.True(t, NonHumanIdentityCreationAuthorityLost(original, &copy))
	}
	copy := *original
	copy.Name = "new"
	copy.PendingOwnerUserID = "recipient"
	require.False(t, NonHumanIdentityCreationAuthorityLost(original, &copy))
	require.True(t, NonHumanIdentityCreationAuthorityLost(original, nil))
}

func TestNonHumanIdentityCreationSharedMemoryOperation(t *testing.T) {
	owner := &User{ID: "owner", Kind: UserKindHuman, Role: RoleMember, Status: StatusActive}
	users := map[string]*User{owner.ID: owner}
	receipts := make(map[[2]string]NonHumanIdentityCreationReceipt)
	request := NonHumanIdentityCreation{CallerID: owner.ID, RequestID: "retry", Fingerprint: strings.Repeat("a", 64), OwnerLimit: 1, NonHumanIdentity: &User{Kind: UserKindNonHuman, OwnerUserID: owner.ID, Name: "Helper", Role: RoleMember, Status: StatusActive}}
	allocated := 0
	allocate := func() string { allocated++; return "agent" }
	first, created, err := request.ApplyToUsers(users, receipts, allocate)
	require.NoError(t, err)
	require.True(t, created)
	first.Name = "caller mutation"
	replay, created, err := request.ApplyToUsers(users, receipts, allocate)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "Helper", replay.Name)
	require.Equal(t, 1, allocated)
	require.Empty(t, request.NonHumanIdentity.ID)
	InvalidateNonHumanIdentityCreationReceipts(receipts, owner.ID)
	_, _, err = request.ApplyToUsers(users, receipts, allocate)
	require.ErrorIs(t, err, ErrPermissionDenied)
	require.Equal(t, 1, allocated)
}

func TestCreateNonHumanIdentityAuditsStoreRefusals(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	ctx := context.Background()
	_, err := f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Helper", "", "", "same-key")
	require.NoError(t, err)
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Other", "", "", "same-key")
	require.ErrorIs(t, err, ErrAlreadyExists)
	require.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityCreated), "step", "request_id_conflict"))
	f.repo.afterGetUserHook = func(stored *User) { f.repo.afterGetUserHook = nil; stored.Status = StatusDeactivated }
	_, err = f.svc.CreateNonHumanIdentity(ctx, HumanCaller(f.owner.ID, SessionSignIn{}, "", ""), "Helper", "", "", "same-key")
	require.ErrorIs(t, err, ErrPermissionDenied)
	require.Equal(t, 1, f.writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityCreated), "step", "authority_revoked"))
}
