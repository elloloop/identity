package app

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/scim"
)

// SCIM shows every account that is not deactivated as active. A write that
// says active:true on such an account repeats what it was shown, so it must
// not store a status: an account pending parental consent, scheduled for
// deletion or invited leaves that state only by its own flow, and SCIM is not
// one of them. Only a deactivated account becomes active.
func TestRepoSCIMStore_ActiveTrueNeverOverwritesAPendingStatus(t *testing.T) {
	ctx := context.Background()
	const email = "ann@example.test"

	writes := map[string]func(*repoSCIMStore) error{
		"PUT": func(s *repoSCIMStore) error {
			_, err := s.ReplaceUser(ctx, "u1", scim.User{Email: email, Active: true})
			return err
		},
		"PATCH": func(s *repoSCIMStore) error {
			_, err := s.PatchUser(ctx, "u1", scim.UserPatch{Active: boolPtr(true)})
			return err
		},
	}
	for path, write := range writes {
		for _, status := range []string{
			service.StatusPendingParentalConsent,
			service.StatusPendingDeletion,
			service.StatusInvited,
			service.StatusActive,
			"a_status_this_server_does_not_know",
		} {
			t.Run(path+"/"+status, func(t *testing.T) {
				fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: email, Status: status}}
				if err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}); err != nil {
					t.Fatalf("%s active:true on %q = %v", path, status, err)
				}
				if got, set := fr.updatedFields["status"]; set {
					t.Fatalf("%s active:true on %q stored status %v, want the status left alone", path, status, got)
				}
				if fr.revokeCalled || fr.delRefreshCalled {
					t.Fatalf("%s active:true on %q revoked access", path, status)
				}
			})
		}
	}
}

func TestRepoSCIMStore_ActiveTrueReactivatesADeactivatedAccount(t *testing.T) {
	ctx := context.Background()
	const email = "ann@example.test"

	for path, write := range map[string]func(*repoSCIMStore) error{
		"PUT": func(s *repoSCIMStore) error {
			_, err := s.ReplaceUser(ctx, "u1", scim.User{Email: email, Active: true})
			return err
		},
		"PATCH": func(s *repoSCIMStore) error {
			_, err := s.PatchUser(ctx, "u1", scim.UserPatch{Active: boolPtr(true)})
			return err
		},
	} {
		t.Run(path, func(t *testing.T) {
			fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: email, Status: service.StatusDeactivated}}
			if err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}); err != nil {
				t.Fatalf("%s active:true on a deactivated account = %v", path, err)
			}
			if got := fr.updatedFields["status"]; got != service.StatusActive {
				t.Fatalf("%s stored status %v, want %q", path, got, service.StatusActive)
			}
		})
	}
}

// Deactivating is the offboarding signal an identity provider sends, so it
// takes effect from every status, pending ones included, and ends access.
func TestRepoSCIMStore_ActiveFalseDeactivatesFromAnyStatus(t *testing.T) {
	ctx := context.Background()
	const email = "ann@example.test"

	for path, write := range map[string]func(*repoSCIMStore) error{
		"PUT": func(s *repoSCIMStore) error {
			_, err := s.ReplaceUser(ctx, "u1", scim.User{Email: email, Active: false})
			return err
		},
		"PATCH": func(s *repoSCIMStore) error {
			_, err := s.PatchUser(ctx, "u1", scim.UserPatch{Active: boolPtr(false)})
			return err
		},
	} {
		for _, status := range []string{
			service.StatusActive,
			service.StatusPendingParentalConsent,
			service.StatusPendingDeletion,
			service.StatusInvited,
		} {
			t.Run(path+"/"+status, func(t *testing.T) {
				fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: email, Status: status}}
				if err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}); err != nil {
					t.Fatalf("%s active:false on %q = %v", path, status, err)
				}
				if got := fr.updatedFields["status"]; got != service.StatusDeactivated {
					t.Fatalf("%s active:false on %q stored status %v, want %q", path, status, got, service.StatusDeactivated)
				}
				if !fr.revokeCalled || !fr.delRefreshCalled {
					t.Fatalf("%s active:false on %q did not end access", path, status)
				}
			})
		}
	}
}

// A PUT that carries other attributes while repeating active:true is how an
// identity provider syncs a profile; it must still apply.
func TestRepoSCIMStore_ProfileSyncOfAPendingAccountStillApplies(t *testing.T) {
	fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: "ann@example.test", Status: service.StatusPendingParentalConsent}}
	s := &repoSCIMStore{repo: fr, logger: zap.NewNop()}
	if _, err := s.ReplaceUser(context.Background(), "u1", scim.User{Email: "ann@example.test", GivenName: "Ann", FamilyName: "Lee", Active: true}); err != nil {
		t.Fatalf("ReplaceUser: %v", err)
	}
	if fr.updatedFields["name"] != "Ann Lee" {
		t.Fatalf("name = %v, want the synced name", fr.updatedFields["name"])
	}
}
