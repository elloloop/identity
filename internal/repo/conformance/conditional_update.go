package conformance

import (
	"context"
	"errors"
	"testing"

	"github.com/elloloop/identity/internal/service"
)

// runConditionalUpdateConformance pins UpdateUserIfStatus: it writes only
// while the user holds the expected status and is not merged away, matches the
// status without regard to case, reports a missing user as ErrNotFound and a
// lost expectation as ErrAccountChanged, and writes nothing on a miss.
func runConditionalUpdateConformance(t *testing.T, driver Driver) {
	t.Helper()
	t.Run(driver.Name+"/UpdateUserIfStatus", func(t *testing.T) {
		ctx := context.Background()
		r := driver.NewRepo(t)
		hit := createTestUser(t, r, "cu-hit@example.com")
		folded := createTestUser(t, r, "cu-case@example.com")
		missed := createTestUser(t, r, "cu-miss@example.com")
		survivor := createTestUser(t, r, "cu-survivor@example.com")
		merged := createTestUser(t, r, "cu-merged@example.com")

		t.Run("hit", func(t *testing.T) {
			if err := r.UpdateUserIfStatus(ctx, hit, service.StatusActive, map[string]any{
				"status": service.StatusDeactivated, "name": "Ann Hit",
			}); err != nil {
				t.Fatalf("UpdateUserIfStatus on a matching status: %v", err)
			}
			got, err := r.GetUser(ctx, hit)
			if err != nil || got == nil || got.Status != service.StatusDeactivated || got.Name != "Ann Hit" {
				t.Fatalf("after a hit: %#v %v", got, err)
			}
		})

		t.Run("status is compared without regard to case", func(t *testing.T) {
			if err := r.UpdateUserIfStatus(ctx, folded, "ACTIVE", map[string]any{"name": "Ann Case"}); err != nil {
				t.Fatalf("UpdateUserIfStatus with an upper-case expectation: %v", err)
			}
		})

		t.Run("miss writes nothing", func(t *testing.T) {
			if err := r.UpdateUser(ctx, missed, map[string]any{"status": service.StatusPendingDeletion}); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			err := r.UpdateUserIfStatus(ctx, missed, service.StatusActive, map[string]any{
				"status": service.StatusDeactivated, "name": "Overwritten",
			})
			if !errors.Is(err, service.ErrAccountChanged) {
				t.Fatalf("UpdateUserIfStatus on a changed status: want ErrAccountChanged, got %v", err)
			}
			got, gerr := r.GetUser(ctx, missed)
			if gerr != nil || got == nil || got.Status != service.StatusPendingDeletion || got.Name == "Overwritten" {
				t.Fatalf("a miss wrote: %#v %v", got, gerr)
			}
		})

		t.Run("merged account is refused whatever its status", func(t *testing.T) {
			if err := r.UpdateUser(ctx, merged, map[string]any{
				"status": service.StatusDeactivated, "merged_into_user_id": survivor,
			}); err != nil {
				t.Fatalf("UpdateUser: %v", err)
			}
			err := r.UpdateUserIfStatus(ctx, merged, service.StatusDeactivated, map[string]any{"status": service.StatusActive})
			if !errors.Is(err, service.ErrAccountChanged) {
				t.Fatalf("UpdateUserIfStatus on a merged account: want ErrAccountChanged, got %v", err)
			}
			got, gerr := r.GetUser(ctx, merged)
			if gerr != nil || got == nil || got.Status != service.StatusDeactivated {
				t.Fatalf("a merged account was written: %#v %v", got, gerr)
			}
		})

		t.Run("unknown user", func(t *testing.T) {
			err := r.UpdateUserIfStatus(ctx, "no-such-user", service.StatusActive, map[string]any{"name": "Nobody"})
			if !errors.Is(err, service.ErrNotFound) {
				t.Fatalf("UpdateUserIfStatus on an unknown user: want ErrNotFound, got %v", err)
			}
		})
	})
}
