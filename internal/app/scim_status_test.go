package app

import (
	"context"
	"errors"
	"fmt"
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

// scimStatusWrites are the SCIM writes that set active, keyed by name, each
// taking the account's id and email and the target state.
var scimStatusWrites = map[string]func(s *repoSCIMStore, id, email string, active bool) error{
	"PUT": func(s *repoSCIMStore, id, email string, active bool) error {
		_, err := s.ReplaceUser(context.Background(), id, scim.User{Email: email, Active: active})
		return err
	},
	"PATCH": func(s *repoSCIMStore, id, _ string, active bool) error {
		_, err := s.PatchUser(context.Background(), id, scim.UserPatch{Active: &active})
		return err
	},
}

// A write that sets a status holds only to the status SCIM read, so another
// writer's change in between survives. A write that leaves the status alone
// does not: it cannot undo that change.
func TestRepoSCIMStore_StatusWriteHoldsToTheStatusItRead(t *testing.T) {
	for path, write := range scimStatusWrites {
		for _, tc := range []struct {
			name   string
			read   string
			active bool
			want   *string // the status the write must hold to; nil for none
		}{
			{"deactivate", service.StatusActive, false, ptr(service.StatusActive)},
			{"deactivate a pending account", service.StatusPendingDeletion, false, ptr(service.StatusPendingDeletion)},
			{"reactivate", service.StatusDeactivated, true, ptr(service.StatusDeactivated)},
			{"profile only", service.StatusActive, true, nil},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: "ann@example.test", Status: tc.read}}
				if err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}, "u1", "ann@example.test", tc.active); err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				switch {
				case tc.want == nil && fr.expectedStatus != nil:
					t.Fatalf("%s held to %q, want an unconditional write", path, *fr.expectedStatus)
				case tc.want != nil && (fr.expectedStatus == nil || *fr.expectedStatus != *tc.want):
					t.Fatalf("%s held to %v, want %q", path, fr.expectedStatus, *tc.want)
				}
			})
		}
	}
}

// A status write that lost its race is a SCIM 409 (scim.ErrChanged, not the
// uniqueness conflict), with nothing revoked and no event: the other writer's
// deletion, hold, merge or deactivation stands, and the IdP reads again.
func TestRepoSCIMStore_StatusWriteThatLostItsRaceIsAConflict(t *testing.T) {
	for path, write := range scimStatusWrites {
		for _, tc := range []struct {
			name string
			read string
			to   bool
		}{
			{"reactivate", service.StatusDeactivated, true},
			{"deactivate", service.StatusActive, false},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				fr := &scimFakeRepo{
					user:      &service.User{ID: "u1", Email: "ann@example.test", Status: tc.read},
					errUpdate: fmt.Errorf("user u1: %w", service.ErrAccountChanged),
				}
				err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}, "u1", "ann@example.test", tc.to)
				if !errors.Is(err, scim.ErrChanged) || errors.Is(err, scim.ErrConflict) {
					t.Fatalf("%s that lost its race = %v, want scim.ErrChanged alone", path, err)
				}
				if fr.revokeCalled || fr.delRefreshCalled {
					t.Fatalf("%s that lost its race revoked access", path)
				}
			})
		}
	}
}

// A user deleted between the read and the write is a 404, as for any write.
func TestRepoSCIMStore_StatusWriteToADeletedAccountIsNotFound(t *testing.T) {
	for path, write := range scimStatusWrites {
		t.Run(path, func(t *testing.T) {
			fr := &scimFakeRepo{
				user:      &service.User{ID: "u1", Email: "ann@example.test", Status: service.StatusActive},
				errUpdate: fmt.Errorf("user u1: %w", service.ErrNotFound),
			}
			if err := write(&repoSCIMStore{repo: fr, logger: zap.NewNop()}, "u1", "ann@example.test", false); !errors.Is(err, scim.ErrNotFound) {
				t.Fatalf("%s on a deleted account = %v, want scim.ErrNotFound", path, err)
			}
		})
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
