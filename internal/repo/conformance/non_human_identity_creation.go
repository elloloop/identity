package conformance

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/elloloop/identity/internal/service"
	"github.com/stretchr/testify/require"
)

func runNonHumanIdentityCreationConformance(t *testing.T, driver Driver) {
	t.Helper()
	ctx := context.Background()
	human := func(t *testing.T, repo service.Repository, name string) string {
		t.Helper()
		id, err := repo.CreateUser(ctx, &service.User{Name: name, Role: service.RoleAdmin, Status: service.StatusActive})
		require.NoError(t, err)
		return id
	}
	fixture := func(t *testing.T) (service.Repository, service.NonHumanIdentityCreation, string) {
		t.Helper()
		repo := driver.NewRepo(t)
		owner := human(t, repo, "Owner")
		caller := human(t, repo, "Caller")
		request := service.NonHumanIdentityCreation{CallerID: caller, RequestID: "retry-key", Fingerprint: strings.Repeat("a", 64), OwnerLimit: 1, NonHumanIdentity: &service.User{Kind: service.UserKindNonHuman, OwnerUserID: owner, Status: service.StatusActive, Role: service.RoleMember, Name: "Helper"}}
		return repo, request, owner
	}
	t.Run(driver.Name+"/NonHumanIdentityCreation", func(t *testing.T) {
		t.Run("ReplayAndConflictAtCapacity", func(t *testing.T) {
			repo, request, _ := fixture(t)
			first, created, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			require.True(t, created)
			require.NoError(t, repo.UpdateUser(ctx, first.ID, map[string]any{"name": "Updated profile"}))
			replay, created, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			require.False(t, created)
			require.Equal(t, first.ID, replay.ID)
			require.Equal(t, "Updated profile", replay.Name)
			conflict := request
			conflict.Fingerprint = strings.Repeat("b", 64)
			_, _, err = repo.CreateNonHumanIdentity(ctx, conflict)
			require.ErrorIs(t, err, service.ErrAlreadyExists)
			other := request
			other.RequestID = "new-key"
			_, _, err = repo.CreateNonHumanIdentity(ctx, other)
			require.ErrorIs(t, err, service.ErrNonHumanIdentityLimitReached)
		})
		t.Run("ConcurrentLostResponse", func(t *testing.T) {
			repo, request, _ := fixture(t)
			const workers = 16
			type result struct {
				nonHumanIdentity *service.User
				created          bool
				err              error
			}
			results := make(chan result, workers)
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() { a, c, e := repo.CreateNonHumanIdentity(ctx, request); results <- result{a, c, e} })
			}
			wg.Wait()
			close(results)
			id := ""
			createdCount := 0
			for result := range results {
				require.NoError(t, result.err)
				if id == "" {
					id = result.nonHumanIdentity.ID
				}
				require.Equal(t, id, result.nonHumanIdentity.ID)
				if result.created {
					createdCount++
				}
			}
			require.Equal(t, 1, createdCount)
			users, err := repo.ListUsers(ctx, service.UserListFilter{Kinds: service.UserKindsNonHuman, OwnerUserID: request.NonHumanIdentity.OwnerUserID})
			require.NoError(t, err)
			require.Len(t, users, 1)
		})
		t.Run("ConcurrentCapacity", func(t *testing.T) {
			repo, request, _ := fixture(t)
			var wg sync.WaitGroup
			errs := make(chan error, 8)
			for i := range 8 {
				wg.Go(func() {
					copy := request
					copy.RequestID = fmt.Sprintf("key-%d", i)
					_, _, err := repo.CreateNonHumanIdentity(ctx, copy)
					errs <- err
				})
			}
			wg.Wait()
			close(errs)
			created := 0
			for err := range errs {
				if err == nil {
					created++
				} else {
					require.ErrorIs(t, err, service.ErrNonHumanIdentityLimitReached)
				}
			}
			require.Equal(t, 1, created)
		})
		t.Run("ReplayRacesOwnershipChange", func(t *testing.T) {
			repo, request, owner := fixture(t)
			nonHumanIdentity, _, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			recipient := human(t, repo, "Recipient")
			start := make(chan struct{})
			replayDone := make(chan error, 1)
			go func() { <-start; _, _, replayErr := repo.CreateNonHumanIdentity(ctx, request); replayDone <- replayErr }()
			close(start)
			changed, _, err := repo.SetNonHumanIdentityOwnership(ctx, nonHumanIdentity.ID, owner, recipient, "", 1)
			require.NoError(t, err)
			require.True(t, changed)
			if replayErr := <-replayDone; replayErr != nil {
				require.ErrorIs(t, replayErr, service.ErrPermissionDenied)
			}
			changed, _, err = repo.SetNonHumanIdentityOwnership(ctx, nonHumanIdentity.ID, recipient, owner, "", 2)
			require.NoError(t, err)
			require.True(t, changed)
			_, _, err = repo.CreateNonHumanIdentity(ctx, request)
			require.ErrorIs(t, err, service.ErrPermissionDenied)
		})

		t.Run("MixedKeyedAndIndependentCapacity", func(t *testing.T) {
			repo, request, _ := fixture(t)
			var wg sync.WaitGroup
			results := make(chan error, 16)
			for i := range 16 {
				wg.Go(func() {
					copy := request
					if i%2 == 0 {
						copy.RequestID = ""
					}
					_, _, err := repo.CreateNonHumanIdentity(ctx, copy)
					results <- err
				})
			}
			wg.Wait()
			close(results)
			for err := range results {
				if err != nil {
					require.ErrorIs(t, err, service.ErrNonHumanIdentityLimitReached)
				}
			}
			count, err := repo.CountUsers(ctx, service.UserListFilter{Kinds: service.UserKindsNonHuman, OwnerUserID: request.NonHumanIdentity.OwnerUserID})
			require.NoError(t, err)
			require.Equal(t, 1, count)
		})
		t.Run("ReplayRacesAccountMerge", func(t *testing.T) {
			repo, request, owner := fixture(t)
			_, _, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			survivor := human(t, repo, "Survivor")
			start := make(chan struct{})
			done := make(chan error, 1)
			go func() { <-start; _, _, err := repo.CreateNonHumanIdentity(ctx, request); done <- err }()
			close(start)
			require.NoError(t, repo.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: owner, NonHumanIdentitiesMax: mergeNonHumanIdentityCap, AtMs: 1}))
			if replayErr := <-done; replayErr != nil {
				require.ErrorIs(t, replayErr, service.ErrPermissionDenied)
			}
			_, _, err = repo.CreateNonHumanIdentity(ctx, request)
			require.ErrorIs(t, err, service.ErrPermissionDenied)
		})

		changes := map[string]func(*testing.T, service.Repository, service.NonHumanIdentityCreation, string, string){
			"TransferAwayAndBack": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				other := human(t, r, "Recipient")
				ok, _, err := r.SetNonHumanIdentityOwnership(ctx, id, owner, other, "", 1)
				require.NoError(t, err)
				require.True(t, ok)
				ok, _, err = r.SetNonHumanIdentityOwnership(ctx, id, other, owner, "", 2)
				require.NoError(t, err)
				require.True(t, ok)
			},
			"AcceptedTransferAndBack": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				other := human(t, r, "Recipient")
				ok, _, err := r.SetNonHumanIdentityOwnership(ctx, id, owner, owner, other, 1)
				require.NoError(t, err)
				require.True(t, ok)
				ok, _, err = r.SettleNonHumanIdentityTransfer(ctx, id, other, true, 2)
				require.NoError(t, err)
				require.True(t, ok)
				ok, _, err = r.SetNonHumanIdentityOwnership(ctx, id, other, owner, "", 3)
				require.NoError(t, err)
				require.True(t, ok)
			},
			"DeactivateReactivate": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				require.NoError(t, r.UpdateUser(ctx, id, map[string]any{"status": service.StatusDeactivated}))
				require.NoError(t, r.UpdateUser(ctx, id, map[string]any{"status": service.StatusActive}))
			},
			"OwnerDeactivateReactivate": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				require.NoError(t, r.UpdateUser(ctx, owner, map[string]any{"status": service.StatusDeactivated}))
				require.NoError(t, r.UpdateUser(ctx, owner, map[string]any{"status": service.StatusActive}))
			},
			"CallerAdminRevokedRestored": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				require.NoError(t, r.UpdateUser(ctx, q.CallerID, map[string]any{"role": service.RoleMember}))
				require.NoError(t, r.UpdateUser(ctx, q.CallerID, map[string]any{"role": service.RoleAdmin}))
			},
			"DeletedSubject": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				require.NoError(t, r.DeleteUser(ctx, id))
			},
			"MergedOwner": func(t *testing.T, r service.Repository, q service.NonHumanIdentityCreation, id, owner string) {
				t.Helper()
				survivor := human(t, r, "Survivor")
				require.NoError(t, r.ApplyAccountMerge(ctx, service.AccountMerge{SurvivorID: survivor, OtherID: owner, NonHumanIdentitiesMax: mergeNonHumanIdentityCap, AtMs: 3}))
			},
		}
		for name, change := range changes {
			t.Run(name, func(t *testing.T) {
				repo, request, owner := fixture(t)
				nonHumanIdentity, _, err := repo.CreateNonHumanIdentity(ctx, request)
				require.NoError(t, err)
				change(t, repo, request, nonHumanIdentity.ID, owner)
				_, _, err = repo.CreateNonHumanIdentity(ctx, request)
				require.ErrorIs(t, err, service.ErrPermissionDenied)
			})
		}
		t.Run("PendingOfferDoesNotInvalidate", func(t *testing.T) {
			repo, request, owner := fixture(t)
			nonHumanIdentity, _, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			recipient := human(t, repo, "Recipient")
			ok, _, err := repo.SetNonHumanIdentityOwnership(ctx, nonHumanIdentity.ID, owner, owner, recipient, 1)
			require.NoError(t, err)
			require.True(t, ok)
			replay, created, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			require.False(t, created)
			require.Equal(t, nonHumanIdentity.ID, replay.ID)
		})
		t.Run("CallerIsolation", func(t *testing.T) {
			repo, request, owner := fixture(t)
			request.OwnerLimit = 5
			first, _, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			request.CallerID = owner
			other, created, err := repo.CreateNonHumanIdentity(ctx, request)
			require.NoError(t, err)
			require.True(t, created)
			require.NotEqual(t, first.ID, other.ID)
		})
		t.Run("CurrentAuthorityAndNoPartialCreation", func(t *testing.T) {
			repo, request, owner := fixture(t)
			require.NoError(t, repo.UpdateUser(ctx, request.CallerID, map[string]any{"role": service.RoleMember}))
			_, _, err := repo.CreateNonHumanIdentity(ctx, request)
			require.ErrorIs(t, err, service.ErrPermissionDenied)
			nonHumanIdentities, err := repo.ListUsers(ctx, service.UserListFilter{Kinds: service.UserKindsNonHuman, OwnerUserID: owner})
			require.NoError(t, err)
			require.Empty(t, nonHumanIdentities)
		})
		if driver.BindProject != nil {
			t.Run("ProjectIsolation", func(t *testing.T) {
				repo, request, _ := fixture(t)
				first, _, err := repo.CreateNonHumanIdentity(ctx, request)
				require.NoError(t, err)
				other := driver.BindProject(t, repo, "receipt-other-project")
				request.CallerID = human(t, other, "Caller")
				request.NonHumanIdentity = &service.User{Kind: service.UserKindNonHuman, OwnerUserID: request.CallerID, Status: service.StatusActive, Role: service.RoleMember, Name: "Helper"}
				nonHumanIdentity, created, err := other.CreateNonHumanIdentity(ctx, request)
				require.NoError(t, err)
				require.True(t, created)
				require.NotEqual(t, first.ID, nonHumanIdentity.ID)
			})
		}
	})
}
